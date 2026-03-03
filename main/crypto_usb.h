/**
 * crypto_usb.h — Общий заголовок проекта Crypto USB
 *
 * Декларации extern "C" функций из encrypt_usb.cpp и decrypt_usb.cpp.
 * Используется для линковки обоих модулей в единую libcrypto_usb.so.
 */

#pragma once

#include <cstdint>
#include <cstddef>
#include <cstdio>

#ifdef __cplusplus
extern "C" {
#endif


/* ==================== Коды возврата ==================== */

#define CUSB_OK           0   /* Успех */
#define CUSB_ERR_OPENSSL -1   /* Внутренняя ошибка OpenSSL */
#define CUSB_ERR_ARGS    -2   /* Некорректные аргументы */
#define CUSB_ERR_IO      -3   /* Ошибка ввода-вывода */
#define CUSB_ERR_FORMAT  -4   /* Неверный формат (не CUSB) */
#define CUSB_ERR_AUTH    -5   /* Аутентификация провалена */
#define CUSB_ERR_VERSION -6   /* Неподдерживаемая версия */
#define CUSB_ERR_ALLOC   -7   /* Ошибка выделения памяти */

/* Методы шифрования */
#define CUSB_METHOD_AES_256_GCM       0
#define CUSB_METHOD_CHACHA20_POLY1305 1


/* ==================== encrypt_usb.cpp ==================== */

/* Файловые операции */
int crypto_encrypt_file(const char* in_path, const char* out_path,
                        const char* key_hex, int method);
int crypto_decrypt_file(const char* in_path, const char* out_path,
                        const char* key_hex);

/* In-place (атомарная замена через temp файл) */
int crypto_encrypt_file_inplace(const char* path,
                                const char* key_hex, int method);
int crypto_decrypt_file_inplace(const char* path, const char* key_hex);

/* Буферные операции */
int crypto_encrypt_buffer(const uint8_t* in, size_t in_len,
                          uint8_t** out, size_t* out_len,
                          const char* key_hex, int method);
int crypto_decrypt_buffer(const uint8_t* in, size_t in_len,
                          uint8_t** out, size_t* out_len,
                          const char* key_hex);

/* Потоковые операции (FILE*) */
int crypto_encrypt_stream(FILE* fin, FILE* fout,
                          const char* key_hex, int method);
int crypto_decrypt_stream(FILE* fin, FILE* fout,
                          const char* key_hex);

/* Утилиты */
void crypto_free(void* ptr);
const char* crypto_get_error(void);
const char* crypto_version(void);
int crypto_verify_header(const char* path);


/* ==================== decrypt_usb.cpp ==================== */

/**
 * Определяет метод шифрования из заголовка файла.
 * @return 0=AES-256-GCM, 1=ChaCha20-Poly1305, <0 = ошибка / не зашифрован
 */
int crypto_detect_method(const char* path);

/**
 * Callback прогресса обработки директории.
 * @param file_path  Путь к текущему файлу
 * @param current    Номер текущего файла (1-based)
 * @param total      Общее количество файлов
 * @param status     0 = успех, <0 = ошибка для этого файла
 */
typedef void (*crypto_progress_fn)(const char* file_path,
                                   int current, int total, int status);

/**
 * Обрабатывает все файлы в директории (шифрование / расшифровка).
 * @param dir_path    Путь к директории (точка монтирования USB)
 * @param key_hex     Мастер-ключ в hex-формате
 * @param action      0 = зашифровать, 1 = расшифровать
 * @param method      Метод шифрования (только для action=0)
 * @param recursive   0 = только верхний уровень, 1 = рекурсивно
 * @param callback    Callback прогресса (может быть NULL)
 * @return Количество успешно обработанных файлов, <0 при критической ошибке
 */
int crypto_process_directory(const char* dir_path, const char* key_hex,
                             int action, int method,
                             int recursive, crypto_progress_fn callback);

/** Считает зашифрованные файлы в директории. */
int crypto_count_encrypted(const char* dir_path, int recursive);

/** Считает незашифрованные файлы в директории. */
int crypto_count_plain(const char* dir_path, int recursive);

/** Проверяет аппаратную поддержку AES-NI. @return 1=есть, 0=нет */
int crypto_has_aes_ni(void);

/** Ошибка файловых операций (отдельный thread-local буфер). */
const char* crypto_fs_get_error(void);


#ifdef __cplusplus
}
#endif
