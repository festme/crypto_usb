/**
 * encrypt_usb.cpp — Криптомодуль проекта Crypto USB
 *
 * Обеспечивает шифрование / расшифровку файлов и буферов на лету.
 * Вызывается из Python через ctypes (extern "C").
 *
 * ╔════════════════════════════════════════════════════════════════╗
 * ║  Алгоритмы (AEAD — аутентифицированное шифрование):          ║
 * ║   method 0 : AES-256-GCM          (AES-NI аппаратное ускор.) ║
 * ║   method 1 : ChaCha20-Poly1305    (быстрый на ARM / без NI)  ║
 * ╚════════════════════════════════════════════════════════════════╝
 *
 * Формат зашифрованного файла (.cusb):
 *   ┌────────┬─────────┬────────┬──────────────┬────────────┬──────────────┬──────────┐
 *   │ MAGIC  │ VERSION │ METHOD │ SALT         │ NONCE      │ CIPHERTEXT   │ AUTH TAG │
 *   │ 4 B    │ 1 B     │ 1 B   │ 16 B         │ 12 B       │ N B          │ 16 B     │
 *   └────────┴─────────┴────────┴──────────────┴────────────┴──────────────┴──────────┘
 *   Заголовок: 34 байта.  Суффикс: 16 байт (authentication tag).
 *
 * Деривация ключа:
 *   master_key (из hex) → HKDF-SHA256(salt, master_key, "crypto-usb-v1") → 32 байта
 *   Каждый файл получает уникальный ключ благодаря случайной соли.
 *
 * Безопасность:
 *   • Случайные salt + nonce генерируются через RAND_bytes (ядро Linux /dev/urandom)
 *   • HKDF предотвращает повторное использование одного ключа
 *   • AEAD гарантирует целостность — подмена данных обнаруживается
 *   • Чувствительные данные в памяти зачищаются через OPENSSL_cleanse
 *   • При провале аутентификации расшифрованные данные уничтожаются
 *
 * Компиляция:
 *   make                  (из корня проекта)
 *   --- или вручную ---
 *   g++ -O2 -shared -fPIC -std=c++17 -o main/libcrypto_usb.so \
 *       main/encrypt_usb.cpp -lcrypto
 */

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/hmac.h>
#include <openssl/err.h>
#include <openssl/crypto.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdarg>
#include <string>
#include <memory>
#include <vector>


/* ========================================================================
 *  Константы
 * ======================================================================== */

static constexpr size_t KEY_LEN    = 32;            // AES-256: 256 бит
static constexpr size_t NONCE_LEN  = 12;            // 96 бит — стандарт для GCM / ChaCha20
static constexpr size_t SALT_LEN   = 16;            // 128 бит — соль для HKDF
static constexpr size_t TAG_LEN    = 16;            // 128 бит — authentication tag
static constexpr size_t CHUNK_SIZE = 64u * 1024u;   // 64 КБ — размер блока потоковой обработки

// Заголовок: MAGIC(4) + VERSION(1) + METHOD(1) + SALT(16) + NONCE(12) = 34
static constexpr size_t HEADER_SIZE = 4 + 1 + 1 + SALT_LEN + NONCE_LEN;

static constexpr uint8_t MAGIC[4] = {'C', 'U', 'S', 'B'};
static constexpr uint8_t CURRENT_VERSION = 0x01;

// Контекстная строка для HKDF (domain separation)
static const char HKDF_INFO[] = "crypto-usb-v1";

// Максимальный размер hex-ключа (поддержка Fernet и произвольных ключей)
static constexpr size_t MAX_KEY_RAW = 128;


/* ========================================================================
 *  Коды возврата
 * ======================================================================== */

static constexpr int RC_OK          =  0;  // Успех
static constexpr int RC_ERR_OPENSSL = -1;  // Внутренняя ошибка OpenSSL
static constexpr int RC_ERR_ARGS    = -2;  // Некорректные аргументы
static constexpr int RC_ERR_IO      = -3;  // Ошибка ввода-вывода (файл)
static constexpr int RC_ERR_FORMAT  = -4;  // Неверный формат файла (не CUSB)
static constexpr int RC_ERR_AUTH    = -5;  // Аутентификация провалена (данные повреждены / неверный ключ)
static constexpr int RC_ERR_VERSION = -6;  // Неподдерживаемая версия формата
static constexpr int RC_ERR_ALLOC   = -7;  // Ошибка выделения памяти


/* ========================================================================
 *  Глобальная ошибка (thread-local, безопасно для многопоточности)
 * ======================================================================== */

static thread_local char g_error_buf[512] = {0};

static void set_error(const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_error_buf, sizeof(g_error_buf), fmt, ap);
    va_end(ap);
}


/* ========================================================================
 *  RAII-обёртка для EVP_CIPHER_CTX (автоматическое освобождение)
 * ======================================================================== */

struct EvpCtxDeleter {
    void operator()(EVP_CIPHER_CTX* ctx) const {
        if (ctx) EVP_CIPHER_CTX_free(ctx);
    }
};
using EvpCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, EvpCtxDeleter>;


/* ========================================================================
 *  RAII-обёртка для FILE* (автоматическое закрытие)
 * ======================================================================== */

struct FileDeleter {
    void operator()(FILE* f) const {
        if (f) fclose(f);
    }
};
using FilePtr = std::unique_ptr<FILE, FileDeleter>;


/* ========================================================================
 *  Заголовок зашифрованного файла (packed — без выравнивания)
 * ======================================================================== */

#pragma pack(push, 1)
struct FileHeader {
    uint8_t magic[4];           // "CUSB"
    uint8_t version;            // 0x01
    uint8_t method;             // 0 = AES-256-GCM, 1 = ChaCha20-Poly1305
    uint8_t salt[SALT_LEN];     // Случайная соль для HKDF
    uint8_t nonce[NONCE_LEN];   // Случайный nonce для AEAD
};
#pragma pack(pop)

static_assert(sizeof(FileHeader) == HEADER_SIZE, "Размер заголовка не совпадает с HEADER_SIZE");


/* ========================================================================
 *  Утилиты
 * ======================================================================== */

/**
 * Парсит hex-строку в массив байтов.
 *
 * @param hex       Входная hex-строка (чётная длина)
 * @param out       Выходной буфер
 * @param out_len   [in] максимальный размер out; [out] сколько байтов записано
 * @return RC_OK при успехе, RC_ERR_ARGS при ошибке
 */
static int hex_to_bytes(const char* hex, uint8_t* out, size_t* out_len) {
    if (!hex || !out || !out_len) {
        set_error("hex_to_bytes: NULL аргумент");
        return RC_ERR_ARGS;
    }

    size_t hex_len = strlen(hex);
    if (hex_len == 0 || hex_len % 2 != 0) {
        set_error("hex_to_bytes: нечётная или нулевая длина hex (%zu)", hex_len);
        return RC_ERR_ARGS;
    }

    size_t byte_count = hex_len / 2;
    if (byte_count > *out_len) {
        set_error("hex_to_bytes: ключ слишком длинный (%zu > %zu)", byte_count, *out_len);
        return RC_ERR_ARGS;
    }

    for (size_t i = 0; i < byte_count; i++) {
        unsigned int byte_val = 0;
        if (sscanf(hex + 2 * i, "%2x", &byte_val) != 1) {
            set_error("hex_to_bytes: невалидный hex на позиции %zu", i * 2);
            return RC_ERR_ARGS;
        }
        out[i] = static_cast<uint8_t>(byte_val);
    }

    *out_len = byte_count;
    return RC_OK;
}


/**
 * HKDF-SHA256: Extract-then-Expand (RFC 5869).
 *
 * Деривация 32-байтного ключа из мастер-ключа произвольной длины.
 * Одна итерация Expand (достаточно для 32 байт, т.к. SHA-256 = 32 байта).
 *
 * @param ikm       Input Keying Material (мастер-ключ)
 * @param ikm_len   Длина IKM в байтах
 * @param salt      Случайная соль (16 байт)
 * @param salt_len  Длина соли
 * @param info      Контекстная строка (domain separation)
 * @param info_len  Длина info
 * @param okm       Output Keying Material (результат, 32 байта)
 * @return RC_OK при успехе
 */
static int hkdf_sha256(const uint8_t* ikm,  size_t ikm_len,
                       const uint8_t* salt, size_t salt_len,
                       const uint8_t* info, size_t info_len,
                       uint8_t* okm) {
    // --- Step 1: Extract ---
    // PRK = HMAC-SHA256(salt, IKM)
    uint8_t prk[32];
    unsigned int prk_len = sizeof(prk);

    if (!HMAC(EVP_sha256(),
              salt, static_cast<int>(salt_len),
              ikm,  ikm_len,
              prk,  &prk_len)) {
        set_error("hkdf: HMAC extract провалился");
        OPENSSL_cleanse(prk, sizeof(prk));
        return RC_ERR_OPENSSL;
    }

    // --- Step 2: Expand (одна итерация, counter = 0x01) ---
    // T(1) = HMAC-SHA256(PRK, info || 0x01)
    std::vector<uint8_t> expand_input;
    expand_input.reserve(info_len + 1);
    expand_input.insert(expand_input.end(), info, info + info_len);
    expand_input.push_back(0x01);

    unsigned int okm_len = 0;
    if (!HMAC(EVP_sha256(),
              prk, static_cast<int>(prk_len),
              expand_input.data(), expand_input.size(),
              okm, &okm_len)) {
        set_error("hkdf: HMAC expand провалился");
        OPENSSL_cleanse(prk, sizeof(prk));
        return RC_ERR_OPENSSL;
    }

    // Очистка промежуточных данных
    OPENSSL_cleanse(prk, sizeof(prk));
    OPENSSL_cleanse(expand_input.data(), expand_input.size());
    return RC_OK;
}


/**
 * Возвращает EVP_CIPHER по номеру метода.
 *
 * @param method  0 = AES-256-GCM, 1 = ChaCha20-Poly1305
 * @return Указатель на EVP_CIPHER или nullptr при неизвестном методе
 */
static const EVP_CIPHER* get_cipher(int method) {
    switch (method) {
        case 0:  return EVP_aes_256_gcm();
        case 1:  return EVP_chacha20_poly1305();
        default:
            set_error("get_cipher: неизвестный метод %d (допустимо: 0=AES-256-GCM, 1=ChaCha20-Poly1305)", method);
            return nullptr;
    }
}


/**
 * Парсит hex-ключ и выполняет HKDF-деривацию.
 *
 * @param key_hex     Hex-строка мастер-ключа (любая чётная длина ≥ 32 символов)
 * @param salt        Случайная соль для HKDF
 * @param derived_key [out] Результат деривации (32 байта AES-256 ключ)
 * @return RC_OK при успехе
 */
static int derive_key(const char* key_hex,
                      const uint8_t salt[SALT_LEN],
                      uint8_t derived_key[KEY_LEN]) {
    // Парсим hex → байты
    uint8_t key_raw[MAX_KEY_RAW];
    size_t key_raw_len = sizeof(key_raw);
    int rc = hex_to_bytes(key_hex, key_raw, &key_raw_len);
    if (rc != RC_OK) {
        OPENSSL_cleanse(key_raw, sizeof(key_raw));
        return rc;
    }

    // Минимальная длина ключа: 16 байт (128 бит)
    if (key_raw_len < 16) {
        set_error("derive_key: ключ слишком короткий (%zu байт, минимум 16)", key_raw_len);
        OPENSSL_cleanse(key_raw, sizeof(key_raw));
        return RC_ERR_ARGS;
    }

    // HKDF: IKM → derived key
    rc = hkdf_sha256(key_raw, key_raw_len,
                     salt, SALT_LEN,
                     reinterpret_cast<const uint8_t*>(HKDF_INFO),
                     strlen(HKDF_INFO),
                     derived_key);

    // Зачистка мастер-ключа из памяти
    OPENSSL_cleanse(key_raw, sizeof(key_raw));
    return rc;
}


/* ========================================================================
 *  Ядро шифрования — файловый поток (FILE*)
 * ======================================================================== */

/**
 * Шифрует данные из fin → fout.
 * Записывает: заголовок → шифротекст → auth tag.
 */
static int do_encrypt(FILE* fin, FILE* fout,
                      const char* key_hex, int method) {
    const EVP_CIPHER* cipher = get_cipher(method);
    if (!cipher) return RC_ERR_ARGS;

    // --- Заполняем заголовок ---
    FileHeader hdr{};
    memcpy(hdr.magic, MAGIC, 4);
    hdr.version = CURRENT_VERSION;
    hdr.method  = static_cast<uint8_t>(method);

    // Генерация криптографически стойких salt и nonce
    if (RAND_bytes(hdr.salt, SALT_LEN) != 1 ||
        RAND_bytes(hdr.nonce, NONCE_LEN) != 1) {
        set_error("do_encrypt: RAND_bytes failed — недостаточно энтропии в системе");
        return RC_ERR_OPENSSL;
    }

    // --- Деривация ключа ---
    uint8_t derived_key[KEY_LEN];
    int rc = derive_key(key_hex, hdr.salt, derived_key);
    if (rc != RC_OK) return rc;

    // --- Запись заголовка ---
    if (fwrite(&hdr, 1, sizeof(hdr), fout) != sizeof(hdr)) {
        set_error("do_encrypt: ошибка записи заголовка");
        OPENSSL_cleanse(derived_key, sizeof(derived_key));
        return RC_ERR_IO;
    }

    // --- Инициализация EVP контекста ---
    EvpCtxPtr ctx(EVP_CIPHER_CTX_new());
    if (!ctx) {
        set_error("do_encrypt: EVP_CIPHER_CTX_new failed");
        OPENSSL_cleanse(derived_key, sizeof(derived_key));
        return RC_ERR_ALLOC;
    }

    if (EVP_EncryptInit_ex(ctx.get(), cipher, nullptr,
                           derived_key, hdr.nonce) != 1) {
        set_error("do_encrypt: EVP_EncryptInit_ex failed");
        OPENSSL_cleanse(derived_key, sizeof(derived_key));
        return RC_ERR_OPENSSL;
    }

    // Ключ больше не нужен в памяти
    OPENSSL_cleanse(derived_key, sizeof(derived_key));

    // --- Потоковое шифрование по блокам ---
    uint8_t in_buf[CHUNK_SIZE];
    uint8_t out_buf[CHUNK_SIZE + EVP_MAX_BLOCK_LENGTH];
    int out_len = 0;

    while (true) {
        size_t nread = fread(in_buf, 1, CHUNK_SIZE, fin);
        if (nread == 0) {
            if (ferror(fin)) {
                set_error("do_encrypt: ошибка чтения входных данных");
                OPENSSL_cleanse(in_buf, sizeof(in_buf));
                return RC_ERR_IO;
            }
            break; // EOF
        }

        if (EVP_EncryptUpdate(ctx.get(), out_buf, &out_len,
                              in_buf, static_cast<int>(nread)) != 1) {
            set_error("do_encrypt: EVP_EncryptUpdate failed");
            OPENSSL_cleanse(in_buf, sizeof(in_buf));
            return RC_ERR_OPENSSL;
        }

        if (out_len > 0) {
            if (fwrite(out_buf, 1, static_cast<size_t>(out_len), fout)
                    != static_cast<size_t>(out_len)) {
                set_error("do_encrypt: ошибка записи шифротекста");
                OPENSSL_cleanse(in_buf, sizeof(in_buf));
                return RC_ERR_IO;
            }
        }
    }

    // --- Финализация ---
    if (EVP_EncryptFinal_ex(ctx.get(), out_buf, &out_len) != 1) {
        set_error("do_encrypt: EVP_EncryptFinal_ex failed");
        return RC_ERR_OPENSSL;
    }
    if (out_len > 0) {
        if (fwrite(out_buf, 1, static_cast<size_t>(out_len), fout)
                != static_cast<size_t>(out_len)) {
            set_error("do_encrypt: ошибка записи финального блока");
            return RC_ERR_IO;
        }
    }

    // --- Записываем auth tag ---
    uint8_t tag[TAG_LEN];
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_GET_TAG,
                            TAG_LEN, tag) != 1) {
        set_error("do_encrypt: не удалось получить auth tag");
        return RC_ERR_OPENSSL;
    }
    if (fwrite(tag, 1, TAG_LEN, fout) != TAG_LEN) {
        set_error("do_encrypt: ошибка записи auth tag");
        return RC_ERR_IO;
    }

    fflush(fout);
    OPENSSL_cleanse(in_buf, sizeof(in_buf));
    return RC_OK;
}


/**
 * Расшифровывает данные из fin → fout.
 * Читает заголовок, определяет метод из заголовка, проверяет auth tag.
 *
 * ВАЖНО: при провале аутентификации (ERR_AUTH) выходной поток
 * содержит неверифицированные данные — вызывающий код должен
 * удалить выходной файл.
 */
static int do_decrypt(FILE* fin, FILE* fout, const char* key_hex) {
    // --- Читаем заголовок ---
    FileHeader hdr{};
    if (fread(&hdr, 1, sizeof(hdr), fin) != sizeof(hdr)) {
        set_error("do_decrypt: не удалось прочитать заголовок "
                  "(файл повреждён или не зашифрован)");
        return RC_ERR_FORMAT;
    }

    // Валидация magic
    if (memcmp(hdr.magic, MAGIC, 4) != 0) {
        set_error("do_decrypt: неверный magic — файл не зашифрован данной программой");
        return RC_ERR_FORMAT;
    }

    // Валидация версии
    if (hdr.version != CURRENT_VERSION) {
        set_error("do_decrypt: неподдерживаемая версия %u (ожидается %u)",
                  hdr.version, CURRENT_VERSION);
        return RC_ERR_VERSION;
    }

    // Получаем шифр из заголовка (метод привязан к файлу, не к текущим настройкам)
    const EVP_CIPHER* cipher = get_cipher(hdr.method);
    if (!cipher) {
        set_error("do_decrypt: неизвестный метод %u в заголовке файла",
                  hdr.method);
        return RC_ERR_FORMAT;
    }

    // --- Определяем размер шифротекста ---
    long pos_after_header = ftell(fin);
    if (pos_after_header < 0) {
        set_error("do_decrypt: ftell failed");
        return RC_ERR_IO;
    }

    if (fseek(fin, 0, SEEK_END) != 0) {
        set_error("do_decrypt: fseek(END) failed");
        return RC_ERR_IO;
    }
    long file_size = ftell(fin);
    if (file_size < 0) {
        set_error("do_decrypt: ftell failed");
        return RC_ERR_IO;
    }

    long min_size = static_cast<long>(HEADER_SIZE + TAG_LEN);
    if (file_size < min_size) {
        set_error("do_decrypt: файл слишком мал (%ld байт, минимум %ld)",
                  file_size, min_size);
        return RC_ERR_FORMAT;
    }

    long ciphertext_len = file_size - static_cast<long>(HEADER_SIZE)
                                    - static_cast<long>(TAG_LEN);

    // --- Читаем auth tag с конца файла ---
    uint8_t tag[TAG_LEN];
    if (fseek(fin, file_size - static_cast<long>(TAG_LEN), SEEK_SET) != 0) {
        set_error("do_decrypt: fseek к auth tag failed");
        return RC_ERR_IO;
    }
    if (fread(tag, 1, TAG_LEN, fin) != TAG_LEN) {
        set_error("do_decrypt: не удалось прочитать auth tag");
        return RC_ERR_IO;
    }

    // Возвращаемся к началу шифротекста
    if (fseek(fin, pos_after_header, SEEK_SET) != 0) {
        set_error("do_decrypt: fseek назад к шифротексту failed");
        return RC_ERR_IO;
    }

    // --- Деривация ключа ---
    uint8_t derived_key[KEY_LEN];
    int rc = derive_key(key_hex, hdr.salt, derived_key);
    if (rc != RC_OK) return rc;

    // --- Инициализация EVP контекста ---
    EvpCtxPtr ctx(EVP_CIPHER_CTX_new());
    if (!ctx) {
        set_error("do_decrypt: EVP_CIPHER_CTX_new failed");
        OPENSSL_cleanse(derived_key, sizeof(derived_key));
        return RC_ERR_ALLOC;
    }

    if (EVP_DecryptInit_ex(ctx.get(), cipher, nullptr,
                           derived_key, hdr.nonce) != 1) {
        set_error("do_decrypt: EVP_DecryptInit_ex failed");
        OPENSSL_cleanse(derived_key, sizeof(derived_key));
        return RC_ERR_OPENSSL;
    }

    OPENSSL_cleanse(derived_key, sizeof(derived_key));

    // --- Потоковая расшифровка ---
    uint8_t in_buf[CHUNK_SIZE];
    uint8_t out_buf[CHUNK_SIZE + EVP_MAX_BLOCK_LENGTH];
    int out_len = 0;
    long remaining = ciphertext_len;

    while (remaining > 0) {
        size_t to_read = (remaining > static_cast<long>(CHUNK_SIZE))
                         ? CHUNK_SIZE
                         : static_cast<size_t>(remaining);

        size_t nread = fread(in_buf, 1, to_read, fin);
        if (nread == 0) {
            if (ferror(fin)) {
                set_error("do_decrypt: ошибка чтения шифротекста");
                OPENSSL_cleanse(in_buf, sizeof(in_buf));
                return RC_ERR_IO;
            }
            break;
        }

        if (EVP_DecryptUpdate(ctx.get(), out_buf, &out_len,
                              in_buf, static_cast<int>(nread)) != 1) {
            set_error("do_decrypt: EVP_DecryptUpdate failed");
            OPENSSL_cleanse(in_buf, sizeof(in_buf));
            OPENSSL_cleanse(out_buf, sizeof(out_buf));
            return RC_ERR_OPENSSL;
        }

        if (out_len > 0) {
            if (fwrite(out_buf, 1, static_cast<size_t>(out_len), fout)
                    != static_cast<size_t>(out_len)) {
                set_error("do_decrypt: ошибка записи расшифрованных данных");
                OPENSSL_cleanse(in_buf, sizeof(in_buf));
                OPENSSL_cleanse(out_buf, sizeof(out_buf));
                return RC_ERR_IO;
            }
        }

        remaining -= static_cast<long>(nread);
    }

    // --- Устанавливаем auth tag и финализируем ---
    // КРИТИЧЕСКИЙ МОМЕНТ: если tag не совпадёт, EVP_DecryptFinal_ex вернёт 0
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_TAG,
                            TAG_LEN, tag) != 1) {
        set_error("do_decrypt: не удалось установить auth tag");
        return RC_ERR_OPENSSL;
    }

    if (EVP_DecryptFinal_ex(ctx.get(), out_buf, &out_len) != 1) {
        set_error("do_decrypt: АУТЕНТИФИКАЦИЯ ПРОВАЛЕНА — "
                  "данные повреждены или ключ неверный");
        OPENSSL_cleanse(out_buf, sizeof(out_buf));
        return RC_ERR_AUTH;
    }

    if (out_len > 0) {
        if (fwrite(out_buf, 1, static_cast<size_t>(out_len), fout)
                != static_cast<size_t>(out_len)) {
            set_error("do_decrypt: ошибка записи финального блока");
            return RC_ERR_IO;
        }
    }

    fflush(fout);
    OPENSSL_cleanse(in_buf, sizeof(in_buf));
    OPENSSL_cleanse(out_buf, sizeof(out_buf));
    return RC_OK;
}


/* ========================================================================
 *  Ядро шифрования — буферы в памяти
 * ======================================================================== */

/**
 * Шифрует буфер данных целиком в памяти.
 * Выделяет *out через malloc — вызывающий код должен освободить через crypto_free().
 */
static int do_encrypt_buffer(const uint8_t* input, size_t input_len,
                             uint8_t** output, size_t* output_len,
                             const char* key_hex, int method) {
    *output     = nullptr;
    *output_len = 0;

    const EVP_CIPHER* cipher = get_cipher(method);
    if (!cipher) return RC_ERR_ARGS;

    // --- Заголовок ---
    FileHeader hdr{};
    memcpy(hdr.magic, MAGIC, 4);
    hdr.version = CURRENT_VERSION;
    hdr.method  = static_cast<uint8_t>(method);

    if (RAND_bytes(hdr.salt, SALT_LEN) != 1 ||
        RAND_bytes(hdr.nonce, NONCE_LEN) != 1) {
        set_error("do_encrypt_buffer: RAND_bytes failed");
        return RC_ERR_OPENSSL;
    }

    // --- Деривация ключа ---
    uint8_t derived_key[KEY_LEN];
    int rc = derive_key(key_hex, hdr.salt, derived_key);
    if (rc != RC_OK) return rc;

    // --- Выделяем выходной буфер ---
    // Для GCM/ChaCha20: ciphertext_len == plaintext_len (без паддинга)
    // +EVP_MAX_BLOCK_LENGTH на случай будущих алгоритмов
    size_t total_size = HEADER_SIZE + input_len + EVP_MAX_BLOCK_LENGTH + TAG_LEN;
    uint8_t* buf = static_cast<uint8_t*>(malloc(total_size));
    if (!buf) {
        set_error("do_encrypt_buffer: malloc(%zu) failed", total_size);
        OPENSSL_cleanse(derived_key, sizeof(derived_key));
        return RC_ERR_ALLOC;
    }

    // Записываем заголовок
    memcpy(buf, &hdr, sizeof(hdr));
    size_t pos = sizeof(hdr);

    // --- EVP шифрование ---
    EvpCtxPtr ctx(EVP_CIPHER_CTX_new());
    if (!ctx) {
        OPENSSL_cleanse(derived_key, sizeof(derived_key));
        free(buf);
        set_error("do_encrypt_buffer: EVP_CIPHER_CTX_new failed");
        return RC_ERR_ALLOC;
    }

    if (EVP_EncryptInit_ex(ctx.get(), cipher, nullptr,
                           derived_key, hdr.nonce) != 1) {
        OPENSSL_cleanse(derived_key, sizeof(derived_key));
        free(buf);
        set_error("do_encrypt_buffer: EVP_EncryptInit_ex failed");
        return RC_ERR_OPENSSL;
    }

    OPENSSL_cleanse(derived_key, sizeof(derived_key));

    int out_len = 0;
    if (input_len > 0) {
        if (EVP_EncryptUpdate(ctx.get(), buf + pos, &out_len,
                              input, static_cast<int>(input_len)) != 1) {
            free(buf);
            set_error("do_encrypt_buffer: EVP_EncryptUpdate failed");
            return RC_ERR_OPENSSL;
        }
        pos += static_cast<size_t>(out_len);
    }

    if (EVP_EncryptFinal_ex(ctx.get(), buf + pos, &out_len) != 1) {
        free(buf);
        set_error("do_encrypt_buffer: EVP_EncryptFinal_ex failed");
        return RC_ERR_OPENSSL;
    }
    pos += static_cast<size_t>(out_len);

    // Auth tag
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_GET_TAG,
                            TAG_LEN, buf + pos) != 1) {
        free(buf);
        set_error("do_encrypt_buffer: не удалось получить auth tag");
        return RC_ERR_OPENSSL;
    }
    pos += TAG_LEN;

    *output     = buf;
    *output_len = pos;
    return RC_OK;
}


/**
 * Расшифровывает буфер данных целиком в памяти.
 * Выделяет *out через malloc — вызывающий код должен освободить через crypto_free().
 * При провале аутентификации *out == NULL, данные не возвращаются.
 */
static int do_decrypt_buffer(const uint8_t* input, size_t input_len,
                             uint8_t** output, size_t* output_len,
                             const char* key_hex) {
    *output     = nullptr;
    *output_len = 0;

    // --- Минимальный размер: заголовок + tag ---
    if (input_len < HEADER_SIZE + TAG_LEN) {
        set_error("do_decrypt_buffer: данные слишком малы (%zu байт, "
                  "минимум %zu)", input_len, HEADER_SIZE + TAG_LEN);
        return RC_ERR_FORMAT;
    }

    // --- Парсим заголовок ---
    FileHeader hdr{};
    memcpy(&hdr, input, sizeof(hdr));

    if (memcmp(hdr.magic, MAGIC, 4) != 0) {
        set_error("do_decrypt_buffer: неверный magic");
        return RC_ERR_FORMAT;
    }
    if (hdr.version != CURRENT_VERSION) {
        set_error("do_decrypt_buffer: неподдерживаемая версия %u", hdr.version);
        return RC_ERR_VERSION;
    }

    const EVP_CIPHER* cipher = get_cipher(hdr.method);
    if (!cipher) return RC_ERR_FORMAT;

    // --- Разбираем структуру буфера ---
    size_t ciphertext_len = input_len - HEADER_SIZE - TAG_LEN;
    const uint8_t* ciphertext = input + HEADER_SIZE;
    const uint8_t* tag        = input + HEADER_SIZE + ciphertext_len;

    // --- Деривация ключа ---
    uint8_t derived_key[KEY_LEN];
    int rc = derive_key(key_hex, hdr.salt, derived_key);
    if (rc != RC_OK) return rc;

    // --- Выделяем выходной буфер ---
    size_t alloc_size = ciphertext_len + EVP_MAX_BLOCK_LENGTH;
    if (alloc_size == 0) alloc_size = 1;  // malloc(0) может вернуть NULL
    uint8_t* buf = static_cast<uint8_t*>(malloc(alloc_size));
    if (!buf) {
        set_error("do_decrypt_buffer: malloc(%zu) failed", alloc_size);
        OPENSSL_cleanse(derived_key, sizeof(derived_key));
        return RC_ERR_ALLOC;
    }

    // --- EVP расшифровка ---
    EvpCtxPtr ctx(EVP_CIPHER_CTX_new());
    if (!ctx) {
        OPENSSL_cleanse(derived_key, sizeof(derived_key));
        free(buf);
        set_error("do_decrypt_buffer: EVP_CIPHER_CTX_new failed");
        return RC_ERR_ALLOC;
    }

    if (EVP_DecryptInit_ex(ctx.get(), cipher, nullptr,
                           derived_key, hdr.nonce) != 1) {
        OPENSSL_cleanse(derived_key, sizeof(derived_key));
        free(buf);
        set_error("do_decrypt_buffer: EVP_DecryptInit_ex failed");
        return RC_ERR_OPENSSL;
    }

    OPENSSL_cleanse(derived_key, sizeof(derived_key));

    int out_len = 0;
    size_t total = 0;

    if (ciphertext_len > 0) {
        if (EVP_DecryptUpdate(ctx.get(), buf, &out_len,
                              ciphertext,
                              static_cast<int>(ciphertext_len)) != 1) {
            OPENSSL_cleanse(buf, alloc_size);
            free(buf);
            set_error("do_decrypt_buffer: EVP_DecryptUpdate failed");
            return RC_ERR_OPENSSL;
        }
        total = static_cast<size_t>(out_len);
    }

    // Устанавливаем tag перед финализацией
    // const_cast безопасен: OpenSSL не модифицирует tag при SET_TAG
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_TAG,
                            TAG_LEN,
                            const_cast<uint8_t*>(tag)) != 1) {
        OPENSSL_cleanse(buf, alloc_size);
        free(buf);
        set_error("do_decrypt_buffer: не удалось установить auth tag");
        return RC_ERR_OPENSSL;
    }

    if (EVP_DecryptFinal_ex(ctx.get(), buf + total, &out_len) != 1) {
        // !! АУТЕНТИФИКАЦИЯ ПРОВАЛЕНА — зачищаем все данные !!
        OPENSSL_cleanse(buf, alloc_size);
        free(buf);
        set_error("do_decrypt_buffer: АУТЕНТИФИКАЦИЯ ПРОВАЛЕНА — "
                  "данные повреждены или ключ неверный");
        return RC_ERR_AUTH;
    }
    total += static_cast<size_t>(out_len);

    *output     = buf;
    *output_len = total;
    return RC_OK;
}


/* ========================================================================
 *  Публичный API (extern "C")
 * ======================================================================== */

extern "C" {


/* ------ Файловые операции ------ */

/**
 * Шифрует файл.
 *
 * @param in_path   Путь к исходному файлу
 * @param out_path  Путь к выходному файлу (создаётся / перезаписывается)
 * @param key_hex   Мастер-ключ в hex-формате
 * @param method    0 = AES-256-GCM, 1 = ChaCha20-Poly1305
 * @return 0 при успехе, отрицательный код при ошибке
 */
int crypto_encrypt_file(const char* in_path, const char* out_path,
                        const char* key_hex, int method) {
    if (!in_path || !out_path || !key_hex) {
        set_error("crypto_encrypt_file: NULL аргумент");
        return RC_ERR_ARGS;
    }

    FilePtr fin(fopen(in_path, "rb"));
    if (!fin) {
        set_error("crypto_encrypt_file: не удалось открыть '%s'", in_path);
        return RC_ERR_IO;
    }

    FilePtr fout(fopen(out_path, "wb"));
    if (!fout) {
        set_error("crypto_encrypt_file: не удалось создать '%s'", out_path);
        return RC_ERR_IO;
    }

    int rc = do_encrypt(fin.get(), fout.get(), key_hex, method);

    // При ошибке удаляем неполный файл
    if (rc != RC_OK) {
        fout.reset();   // Закрываем перед удалением
        remove(out_path);
    }

    return rc;
}


/**
 * Расшифровывает файл.
 * Метод шифрования определяется из заголовка файла автоматически.
 *
 * @param in_path   Путь к зашифрованному файлу
 * @param out_path  Путь к выходному файлу (создаётся / перезаписывается)
 * @param key_hex   Мастер-ключ в hex-формате
 * @return 0 при успехе, -5 (ERR_AUTH) при неверном ключе / повреждении
 */
int crypto_decrypt_file(const char* in_path, const char* out_path,
                        const char* key_hex) {
    if (!in_path || !out_path || !key_hex) {
        set_error("crypto_decrypt_file: NULL аргумент");
        return RC_ERR_ARGS;
    }

    FilePtr fin(fopen(in_path, "rb"));
    if (!fin) {
        set_error("crypto_decrypt_file: не удалось открыть '%s'", in_path);
        return RC_ERR_IO;
    }

    FilePtr fout(fopen(out_path, "wb"));
    if (!fout) {
        set_error("crypto_decrypt_file: не удалось создать '%s'", out_path);
        return RC_ERR_IO;
    }

    int rc = do_decrypt(fin.get(), fout.get(), key_hex);

    // При ошибке (особенно AUTH) удаляем выходной файл
    // чтобы не оставлять неверифицированные данные на диске
    if (rc != RC_OK) {
        fout.reset();
        remove(out_path);
    }

    return rc;
}


/* ------ In-place операции (атомарная замена через temp файл) ------ */

/**
 * Шифрует файл «на месте» (атомарная замена через временный файл).
 *
 * 1. Шифрует input → input.cusb_tmp
 * 2. При успехе: rename(tmp → original) — атомарная операция на Linux
 * 3. При ошибке: удаляет tmp, оригинал не тронут
 */
int crypto_encrypt_file_inplace(const char* path,
                                const char* key_hex, int method) {
    if (!path || !key_hex) {
        set_error("crypto_encrypt_file_inplace: NULL аргумент");
        return RC_ERR_ARGS;
    }

    std::string tmp_path = std::string(path) + ".cusb_tmp";

    int rc = crypto_encrypt_file(path, tmp_path.c_str(), key_hex, method);
    if (rc != RC_OK) {
        remove(tmp_path.c_str());
        return rc;
    }

    // Атомарная замена (на одной ФС — гарантировано POSIX)
    if (rename(tmp_path.c_str(), path) != 0) {
        set_error("crypto_encrypt_file_inplace: rename failed: %s",
                  strerror(errno));
        remove(tmp_path.c_str());
        return RC_ERR_IO;
    }

    return RC_OK;
}


/**
 * Расшифровывает файл «на месте» (атомарная замена через временный файл).
 */
int crypto_decrypt_file_inplace(const char* path, const char* key_hex) {
    if (!path || !key_hex) {
        set_error("crypto_decrypt_file_inplace: NULL аргумент");
        return RC_ERR_ARGS;
    }

    std::string tmp_path = std::string(path) + ".cusb_tmp";

    int rc = crypto_decrypt_file(path, tmp_path.c_str(), key_hex);
    if (rc != RC_OK) {
        remove(tmp_path.c_str());
        return rc;
    }

    if (rename(tmp_path.c_str(), path) != 0) {
        set_error("crypto_decrypt_file_inplace: rename failed: %s",
                  strerror(errno));
        remove(tmp_path.c_str());
        return RC_ERR_IO;
    }

    return RC_OK;
}


/* ------ Буферные операции (для pipe / Python ctypes) ------ */

/**
 * Шифрует буфер данных в памяти.
 *
 * @param in        Указатель на входные данные
 * @param in_len    Размер входных данных
 * @param out       [out] Указатель на выделенный буфер результата
 * @param out_len   [out] Размер результата
 * @param key_hex   Мастер-ключ в hex-формате
 * @param method    0 = AES-256-GCM, 1 = ChaCha20-Poly1305
 * @return 0 при успехе; *out нужно освободить через crypto_free()
 */
int crypto_encrypt_buffer(const uint8_t* in, size_t in_len,
                          uint8_t** out, size_t* out_len,
                          const char* key_hex, int method) {
    if (!out || !out_len || !key_hex) {
        set_error("crypto_encrypt_buffer: NULL аргумент");
        return RC_ERR_ARGS;
    }
    if (!in && in_len > 0) {
        set_error("crypto_encrypt_buffer: in==NULL при in_len>0");
        return RC_ERR_ARGS;
    }
    return do_encrypt_buffer(in, in_len, out, out_len, key_hex, method);
}


/**
 * Расшифровывает буфер данных в памяти.
 * При провале аутентификации *out остаётся NULL (данные не утекают).
 *
 * @param in        Зашифрованные данные (заголовок + шифротекст + tag)
 * @param in_len    Размер входных данных
 * @param out       [out] Указатель на выделенный буфер результата
 * @param out_len   [out] Размер расшифрованных данных
 * @param key_hex   Мастер-ключ в hex-формате
 * @return 0 при успехе; *out нужно освободить через crypto_free()
 */
int crypto_decrypt_buffer(const uint8_t* in, size_t in_len,
                          uint8_t** out, size_t* out_len,
                          const char* key_hex) {
    if (!in || !out || !out_len || !key_hex) {
        set_error("crypto_decrypt_buffer: NULL аргумент");
        return RC_ERR_ARGS;
    }
    return do_decrypt_buffer(in, in_len, out, out_len, key_hex);
}


/* ------ Утилиты ------ */

/**
 * Освобождает память, выделенную crypto_encrypt_buffer / crypto_decrypt_buffer.
 */
void crypto_free(void* ptr) {
    if (ptr) free(ptr);
}


/**
 * Возвращает описание последней ошибки (thread-local).
 */
const char* crypto_get_error(void) {
    return g_error_buf;
}


/**
 * Возвращает строку версии криптомодуля.
 */
const char* crypto_version(void) {
    return "crypto-usb v1.0 | AES-256-GCM + ChaCha20-Poly1305 | HKDF-SHA256";
}


/**
 * Проверяет, является ли файл зашифрованным (валидный заголовок CUSB).
 * Не выполняет расшифровку — только проверка magic + version + method.
 *
 * @param path  Путь к файлу
 * @return 0 = валидный зашифрованный файл, иначе код ошибки
 */
int crypto_verify_header(const char* path) {
    if (!path) {
        set_error("crypto_verify_header: NULL аргумент");
        return RC_ERR_ARGS;
    }

    FilePtr f(fopen(path, "rb"));
    if (!f) {
        set_error("crypto_verify_header: не удалось открыть '%s'", path);
        return RC_ERR_IO;
    }

    FileHeader hdr{};
    if (fread(&hdr, 1, sizeof(hdr), f.get()) != sizeof(hdr)) {
        set_error("crypto_verify_header: файл меньше %zu байт", sizeof(hdr));
        return RC_ERR_FORMAT;
    }

    if (memcmp(hdr.magic, MAGIC, 4) != 0) {
        set_error("crypto_verify_header: неверный magic");
        return RC_ERR_FORMAT;
    }

    if (hdr.version != CURRENT_VERSION) {
        set_error("crypto_verify_header: неподдерживаемая версия %u", hdr.version);
        return RC_ERR_VERSION;
    }

    if (get_cipher(hdr.method) == nullptr) {
        return RC_ERR_FORMAT;
    }

    return RC_OK;
}


/* ------ Потоковые операции (FILE*) ------ */

/**
 * Шифрует поток данных: fin → fout.
 * Обёртка над do_encrypt для вызова из decrypt_usb.cpp и Python.
 */
int crypto_encrypt_stream(FILE* fin, FILE* fout,
                          const char* key_hex, int method) {
    if (!fin || !fout || !key_hex) {
        set_error("crypto_encrypt_stream: NULL аргумент");
        return RC_ERR_ARGS;
    }
    return do_encrypt(fin, fout, key_hex, method);
}


/**
 * Расшифровывает поток данных: fin → fout.
 * Метод определяется автоматически из заголовка потока.
 */
int crypto_decrypt_stream(FILE* fin, FILE* fout,
                          const char* key_hex) {
    if (!fin || !fout || !key_hex) {
        set_error("crypto_decrypt_stream: NULL аргумент");
        return RC_ERR_ARGS;
    }
    return do_decrypt(fin, fout, key_hex);
}


} // extern "C"
