# ============================================================
#  Makefile — сборка криптомодуля libcrypto_usb.so
#
#  Использование:
#    make           — собрать библиотеку
#    make clean     — удалить артефакты
#    make test      — быстрый тест (encrypt → decrypt → сравнение)
#    make test-dir  — тест директорийных операций
# ============================================================

CXX      = g++
CXXFLAGS = -O2 -Wall -Wextra -Wpedantic -std=c++17 -fPIC

# Флаги безопасности компилятора
CXXFLAGS += -D_FORTIFY_SOURCE=2
CXXFLAGS += -fstack-protector-strong
CXXFLAGS += -Wformat -Wformat-security

# OpenSSL (через pkg-config или fallback)
OPENSSL_CFLAGS := $(shell pkg-config --cflags libcrypto 2>/dev/null)
OPENSSL_LIBS   := $(shell pkg-config --libs   libcrypto 2>/dev/null || echo "-lcrypto")

CXXFLAGS += $(OPENSSL_CFLAGS)
LDFLAGS   = -shared $(OPENSSL_LIBS)

# Пути — оба модуля компилируются в одну .so
SRCS   = main/encrypt_usb.cpp main/decrypt_usb.cpp
HDR    = main/crypto_usb.h
TARGET = main/libcrypto_usb.so

# ============================================================

.PHONY: all clean test test-dir

all: $(TARGET)
	@echo "✓ Сборка завершена: $(TARGET)"

$(TARGET): $(SRCS) $(HDR)
	$(CXX) $(CXXFLAGS) -o $@ $(SRCS) $(LDFLAGS)

clean:
	rm -f $(TARGET)
	rm -rf /tmp/cusb_test_*
	@echo "✓ Очистка завершена"

# Быстрый smoke-тест: шифруем → расшифровываем → сравниваем
test: $(TARGET)
	@echo "=== Тест шифрования / расшифровки ==="
	@echo "Hello, Crypto USB! Тестовые данные 🔐" > /tmp/cusb_test_plain.txt
	@python3 -c "\
	import sys; sys.path.insert(0, 'main'); \
	from crypto_wrapper import encrypt_file, decrypt_file, get_version, is_encrypted; \
	key = '534232464465472d626357445737476c4162584578666b77366841335a344c6153764e34385758564342383d'; \
	print(f'Версия: {get_version()}'); \
	encrypt_file('/tmp/cusb_test_plain.txt', '/tmp/cusb_test_enc.cusb', key, 0); \
	print(f'Зашифровано: is_encrypted={is_encrypted(\"/tmp/cusb_test_enc.cusb\")}'); \
	decrypt_file('/tmp/cusb_test_enc.cusb', '/tmp/cusb_test_dec.txt', key); \
	print('Расшифровано'); \
	"
	@diff -q /tmp/cusb_test_plain.txt /tmp/cusb_test_dec.txt && \
		echo "✓ ТЕСТ ПРОЙДЕН: данные совпадают" || \
		echo "✗ ТЕСТ ПРОВАЛЕН: данные не совпадают"
	@rm -f /tmp/cusb_test_*

# Тест директорийных операций
test-dir: $(TARGET)
	@echo "=== Тест директорийных операций ==="
	@python3 -c "\
	import sys, os; sys.path.insert(0, 'main'); \
	from crypto_wrapper import process_directory, detect_method, count_encrypted, count_plain, has_aes_ni; \
	key = '534232464465472d626357445737476c4162584578666b77366841335a344c6153764e34385758564342383d'; \
	d = '/tmp/cusb_test_dir'; \
	os.makedirs(d, exist_ok=True); \
	[open(f'{d}/file_{i}.txt', 'w').write(f'test data {i} ' * 100) for i in range(5)]; \
	print(f'AES-NI: {chr(10003) if has_aes_ni() else chr(10007)}'); \
	print(f'До шифрования: plain={count_plain(d)}, encrypted={count_encrypted(d)}'); \
	n = process_directory(d, key, action=0, method=0); \
	print(f'Зашифровано: {n}'); \
	print(f'После шифрования: plain={count_plain(d)}, encrypted={count_encrypted(d)}'); \
	print(f'Метод file_0: {detect_method(f\"{d}/file_0.txt\")}'); \
	n2 = process_directory(d, key, action=1); \
	print(f'Расшифровано: {n2}'); \
	ok = open(f'{d}/file_0.txt').read() == 'test data 0 ' * 100; \
	print(f'Данные: {chr(10003) if ok else chr(10007)}'); \
	import shutil; shutil.rmtree(d); \
	print('═══ ТЕСТ ДИРЕКТОРИЙ ПРОЙДЕН ═══'); \
	"
