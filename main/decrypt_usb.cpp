/**
 * decrypt_usb.cpp — Файловая система + потоковые операции Crypto USB
 *
 * Модуль высокого уровня: обход директорий, авто-детект метода шифрования,
 * batch-обработка файлов на USB-накопителе с оптимизацией I/O.
 *
 * Линкуется вместе с encrypt_usb.cpp в единую libcrypto_usb.so.
 * Вызывает функции из encrypt_usb.cpp через extern "C" декларации.
 *
 * Оптимизации для USB:
 *   • posix_fadvise(SEQUENTIAL) — подсказка ядру читать последовательно
 *   • Prefetch следующего файла — ядро загружает его в page cache заранее
 *   • Сортировка файлов по имени — предсказуемый порядок доступа
 *   • Пропуск скрытых файлов и временных файлов .cusb_tmp
 *
 * Компиляция (вместе с encrypt_usb.cpp):
 *   g++ -O2 -shared -fPIC -std=c++17 -o main/libcrypto_usb.so \
 *       main/encrypt_usb.cpp main/decrypt_usb.cpp -lcrypto
 */

#include "crypto_usb.h"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstdarg>

#include <filesystem>
#include <vector>
#include <string>
#include <algorithm>

/* POSIX: fadvise для оптимизации чтения с USB */
#include <fcntl.h>
#include <unistd.h>

#if defined(__x86_64__) || defined(__i386__)
#include <cpuid.h>
#endif

namespace fs = std::filesystem;

/* ========================================================================
 *  Константы (идентичны encrypt_usb.cpp)
 * ======================================================================== */

static constexpr size_t CUSB_SALT_LEN = 16;
static constexpr size_t CUSB_NONCE_LEN = 12;
static constexpr size_t CUSB_HEADER_SIZE = 4 + 1 + 1 + CUSB_SALT_LEN + CUSB_NONCE_LEN;
static constexpr size_t CUSB_TAG_LEN = 16;

static constexpr uint8_t CUSB_MAGIC[4] = {'C', 'U', 'S', 'B'};

/* ========================================================================
 *  Заголовок (для чтения — packed)
 * ======================================================================== */

#pragma pack(push, 1)
struct CusbHeader
{
    uint8_t magic[4];
    uint8_t version;
    uint8_t method; /* 0 = AES-256-GCM, 1 = ChaCha20-Poly1305 */
    uint8_t salt[CUSB_SALT_LEN];
    uint8_t nonce[CUSB_NONCE_LEN];
};
#pragma pack(pop)

static_assert(sizeof(CusbHeader) == CUSB_HEADER_SIZE,
              "Размер CusbHeader не совпадает с CUSB_HEADER_SIZE");

/* ========================================================================
 *  Thread-local буфер ошибок (отдельный от encrypt_usb.cpp)
 * ======================================================================== */

static thread_local char g_fs_error[512] = {0};

static void set_fs_error(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_fs_error, sizeof(g_fs_error), fmt, ap);
    va_end(ap);
}

/* ========================================================================
 *  Внутренние утилиты
 * ======================================================================== */

/**
 * Проверяет, нужно ли пропустить файл при обходе.
 * Пропускаются: скрытые файлы, временные .cusb_tmp, пустые имена.
 */
static bool should_skip_file(const fs::path &filepath)
{
    const std::string name = filepath.filename().string();
    if (name.empty() || name[0] == '.')
        return true;
    if (name.find(".cusb_tmp") != std::string::npos)
        return true;
    return false;
}

/**
 * Проверяет, нужно ли пропустить директорию при рекурсивном обходе.
 * Пропускаются: скрытые директории (.Trash-1000, .Spotlight и т.д.)
 */
static bool should_skip_directory(const fs::path &dirpath)
{
    const std::string name = dirpath.filename().string();
    if (name.empty() || name[0] == '.')
        return true;
    return false;
}

/**
 * Подсказка ядру: последовательное чтение файла.
 * Вызывается перед обработкой — ядро активирует readahead.
 */
static void hint_sequential(const char *path)
{
    int fd = open(path, O_RDONLY);
    if (fd >= 0)
    {
        posix_fadvise(fd, 0, 0, POSIX_FADV_SEQUENTIAL);
        close(fd);
    }
}

/**
 * Подсказка ядру: загрузить файл в page cache заранее.
 * Вызывается для СЛЕДУЮЩЕГО файла, пока обрабатывается текущий.
 */
static void prefetch_file(const char *path)
{
    int fd = open(path, O_RDONLY);
    if (fd >= 0)
    {
        posix_fadvise(fd, 0, 0, POSIX_FADV_WILLNEED);
        close(fd);
    }
}

/**
 * Собирает файлы из директории в вектор, фильтруя по action.
 *
 * @param dir_path   Путь к директории
 * @param action     0 = собрать незашифрованные, 1 = собрать зашифрованные
 * @param recursive  Рекурсивный обход
 * @param files      [out] Вектор путей к файлам
 * @return 0 при успехе, <0 при ошибке
 */
static int collect_files(const char *dir_path, int action, int recursive,
                         std::vector<std::string> &files)
{
    std::error_code ec;

    if (!fs::is_directory(dir_path, ec))
    {
        set_fs_error("collect_files: '%s' не является директорией", dir_path);
        return CUSB_ERR_IO;
    }

    auto process_entry = [&](const fs::directory_entry &entry)
    {
        if (!entry.is_regular_file(ec))
            return;
        if (should_skip_file(entry.path()))
            return;

        const std::string path_str = entry.path().string();
        int is_encrypted = crypto_verify_header(path_str.c_str());

        if (action == 0 && is_encrypted != 0)
        {
            /* Шифрование: берём только незашифрованные файлы */
            files.push_back(path_str);
        }
        else if (action == 1 && is_encrypted == 0)
        {
            /* Расшифровка: берём только зашифрованные файлы */
            files.push_back(path_str);
        }
    };

    if (recursive)
    {
        for (auto it = fs::recursive_directory_iterator(dir_path,
                                                        fs::directory_options::skip_permission_denied, ec);
             it != fs::recursive_directory_iterator(); ++it)
        {
            /* Пропускаем скрытые директории целиком (.Trash-1000 и т.д.) */
            if (it->is_directory(ec) && should_skip_directory(it->path()))
            {
                it.disable_recursion_pending();
                continue;
            }
            process_entry(*it);
        }
    }
    else
    {
        for (const auto &e : fs::directory_iterator(dir_path, ec))
        {
            process_entry(e);
        }
    }

    /* Сортировка — предсказуемый порядок для последовательного I/O на USB */
    std::sort(files.begin(), files.end());
    return 0;
}

/* ========================================================================
 *  Публичный API (extern "C")
 * ======================================================================== */

extern "C"
{

    int crypto_detect_method(const char *path)
    {
        if (!path)
            return CUSB_ERR_ARGS;

        FILE *f = fopen(path, "rb");
        if (!f)
        {
            set_fs_error("crypto_detect_method: не удалось открыть '%s'", path);
            return CUSB_ERR_IO;
        }

        CusbHeader hdr{};
        size_t nread = fread(&hdr, 1, sizeof(hdr), f);
        fclose(f);

        if (nread != sizeof(hdr))
        {
            set_fs_error("crypto_detect_method: файл '%s' слишком мал для заголовка", path);
            return CUSB_ERR_FORMAT;
        }

        if (memcmp(hdr.magic, CUSB_MAGIC, 4) != 0)
        {
            set_fs_error("crypto_detect_method: '%s' не зашифрован (неверный magic)", path);
            return CUSB_ERR_FORMAT;
        }

        if (hdr.version != 0x01)
        {
            set_fs_error("crypto_detect_method: '%s' версия %u не поддерживается",
                         path, hdr.version);
            return CUSB_ERR_VERSION;
        }

        if (hdr.method > 1)
        {
            set_fs_error("crypto_detect_method: '%s' неизвестный метод %u",
                         path, hdr.method);
            return CUSB_ERR_FORMAT;
        }

        return static_cast<int>(hdr.method);
    }

    int crypto_process_directory(const char *dir_path, const char *key_hex,
                                 int action, int method,
                                 int recursive, crypto_progress_fn callback)
    {
        if (!dir_path || !key_hex)
        {
            set_fs_error("crypto_process_directory: NULL аргумент");
            return CUSB_ERR_ARGS;
        }

        if (action != 0 && action != 1)
        {
            set_fs_error("crypto_process_directory: action=%d (допустимо: 0=encrypt, 1=decrypt)",
                         action);
            return CUSB_ERR_ARGS;
        }

        /* --- Сбор файлов --- */
        std::vector<std::string> files;
        int rc = collect_files(dir_path, action, recursive, files);
        if (rc != 0)
            return rc;

        int total = static_cast<int>(files.size());
        int success = 0;

        /* --- Обработка файлов --- */
        for (int i = 0; i < total; i++)
        {
            const char *fpath = files[i].c_str();

            /* Подсказка ядру: текущий файл — последовательное чтение */
            hint_sequential(fpath);

            /* Prefetch: начать загрузку следующего файла в page cache */
            if (i + 1 < total)
            {
                prefetch_file(files[i + 1].c_str());
            }

            int status;
            if (action == 0)
            {
                /* Шифрование: используем заданный method */
                status = crypto_encrypt_file_inplace(fpath, key_hex, method);
            }
            else
            {
                /*
                 * Расшифровка: метод определяется АВТОМАТИЧЕСКИ из заголовка файла.
                 * crypto_decrypt_file_inplace внутри читает hdr.method и выбирает
                 * правильный алгоритм (AES-256-GCM или ChaCha20-Poly1305).
                 * Нам не нужно передавать method — заголовок содержит всё.
                 */
                status = crypto_decrypt_file_inplace(fpath, key_hex);
            }

            if (status == 0)
                success++;

            /* Callback прогресса в Python */
            if (callback)
            {
                callback(fpath, i + 1, total, status);
            }
        }

        return success;
    }

    int crypto_count_encrypted(const char *dir_path, int recursive)
    {
        if (!dir_path)
            return CUSB_ERR_ARGS;

        std::vector<std::string> files;
        /* action=1 → собрать зашифрованные */
        int rc = collect_files(dir_path, 1, recursive, files);
        if (rc != 0)
            return rc;

        return static_cast<int>(files.size());
    }

    int crypto_count_plain(const char *dir_path, int recursive)
    {
        if (!dir_path)
            return CUSB_ERR_ARGS;

        std::vector<std::string> files;
        /* action=0 → собрать незашифрованные */
        int rc = collect_files(dir_path, 0, recursive, files);
        if (rc != 0)
            return rc;

        return static_cast<int>(files.size());
    }

    int crypto_has_aes_ni(void)
    {
#if defined(__x86_64__) || defined(__i386__)
        unsigned int eax, ebx, ecx, edx;
        if (__get_cpuid(1, &eax, &ebx, &ecx, &edx))
        {
            /* Бит 25 в ECX = AES-NI */
            return (ecx & (1u << 25)) ? 1 : 0;
        }
#endif
        return 0;
    }

    const char *crypto_fs_get_error(void)
    {
        return g_fs_error;
    }

} /* extern "C" */
