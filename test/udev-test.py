"""
PyUdev - Примеры для начинающих
Библиотека для работы с устройствами в Linux (USB-флешки, диски, мыши и т.д.)
"""

import pyudev
import time


# ============================================================================
# ПРИМЕР 1: Основы - создание Context и получение списка всех устройств
# ============================================================================

def primer_1_osnovy():
    """
    Context - это главный объект pyudev.
    Через него мы получаем доступ ко всем устройствам в системе.
    """
    print("=" * 70)
    print("ПРИМЕР 1: Основы работы с pyudev")
    print("=" * 70)
    
    # Создаём Context - это как "дверь" в мир устройств Linux
    context = pyudev.Context()
    
    # Получаем список ВСЕХ устройств (их может быть очень много!)
    all_devices = context.list_devices()
    
    # Выведем первые 5 устройств, чтобы посмотреть что это
    print("\nПервые 5 устройств в системе:")
    for i, device in enumerate(all_devices):
        if i >= 5:  # Останавливаемся на 5-м
            break
        print(f"{i+1}. {device.sys_name} (тип: {device.subsystem})")
    
    print("\n")


# ============================================================================
# ПРИМЕР 2: Поиск USB-устройств
# ============================================================================

def primer_2_usb_devices():
    """
    Ищем все USB-устройства в системе.
    USB - это флешки, мыши, клавиатуры, принтеры и т.д.
    """
    print("=" * 70)
    print("ПРИМЕР 2: Поиск всех USB-устройств")
    print("=" * 70)
    
    context = pyudev.Context()
    
    # Фильтруем только USB-устройства (subsystem='usb')
    usb_devices = context.list_devices(subsystem='usb')
    
    print("\nНайденные USB-устройства:")
    for device in usb_devices:
        # Получаем информацию о производителе и модели
        vendor = device.get('ID_VENDOR', 'Неизвестно')
        model = device.get('ID_MODEL', 'Неизвестно')
        
        print(f"\n📱 Устройство: {device.sys_name}")
        print(f"   Производитель: {vendor}")
        print(f"   Модель: {model}")
    
    print("\n")


# ============================================================================
# ПРИМЕР 3: Поиск USB-флешек (накопителей)
# ============================================================================

def primer_3_usb_fleshki():
    """
    Ищем именно USB-флешки (не мыши, не клавиатуры, а накопители).
    В Linux флешки - это блочные устройства (block devices).
    """
    print("=" * 70)
    print("ПРИМЕР 3: Поиск USB-флешек")
    print("=" * 70)
    
    context = pyudev.Context()
    
    # Ищем блочные устройства (диски) с типом 'disk'
    # subsystem='block' - это диски, флешки, CD-ROM и т.д.
    # DEVTYPE='disk' - именно диск, а не раздел
    block_devices = context.list_devices(subsystem='block', DEVTYPE='disk')
    
    print("\nUSB-флешки в системе:")
    found_usb_flash = False
    
    for device in block_devices:
        # Проверяем, что это именно USB-устройство
        if device.get('ID_BUS') == 'usb':
            # Проверяем, что это съёмное устройство (флешка)
            removable = device.attributes.asstring('removable')
            
            if removable == '1':
                found_usb_flash = True
                print(f"\n💾 Флешка: {device.device_node}")
                print(f"   Модель: {device.get('ID_MODEL', 'Неизвестно')}")
                print(f"   Серийный номер: {device.get('ID_SERIAL_SHORT', 'Нет')}")
                
                # Получаем размер флешки
                size_sectors = device.attributes.asstring('size')
                if size_sectors:
                    size_gb = int(size_sectors) * 512 / (1024**3)
                    print(f"   Размер: {size_gb:.2f} GB")
    
    if not found_usb_flash:
        print("\n⚠️  USB-флешки не найдены (подключи флешку и запусти снова)")
    
    print("\n")


# ============================================================================
# ПРИМЕР 4: Подробная информация об устройстве
# ============================================================================

def primer_4_podrobnaya_info():
    """
    Показываем ВСЮ информацию о первой найденной флешке.
    Это чтобы понять, какие данные можно получить.
    """
    print("=" * 70)
    print("ПРИМЕР 4: Подробная информация об устройстве")
    print("=" * 70)
    
    context = pyudev.Context()
    
    # Ищем первую USB-флешку
    for device in context.list_devices(subsystem='block', DEVTYPE='disk'):
        if device.get('ID_BUS') == 'usb':
            print(f"\n🔍 Анализируем устройство: {device.device_node}\n")
            
            # 1. Основные пути
            print("📂 ПУТИ:")
            print(f"   device_node (файл в /dev): {device.device_node}")
            print(f"   sys_path (путь в /sys): {device.sys_path}")
            print(f"   sys_name: {device.sys_name}")
            
            # 2. Классификация
            print("\n📋 ТИП УСТРОЙСТВА:")
            print(f"   subsystem: {device.subsystem}")
            print(f"   device_type: {device.device_type}")
            
            # 3. Свойства (properties) - это метаданные от udev
            print("\n🏷️  СВОЙСТВА (самые важные):")
            important_props = [
                'ID_VENDOR', 'ID_MODEL', 'ID_SERIAL', 'ID_SERIAL_SHORT',
                'ID_BUS', 'ID_FS_TYPE', 'ID_PATH'
            ]
            for prop in important_props:
                value = device.get(prop, 'нет данных')
                print(f"   {prop}: {value}")
            
            # 4. Атрибуты (attributes) - это файлы в /sys
            print("\n⚙️  АТРИБУТЫ (примеры):")
            try:
                print(f"   size (в секторах): {device.attributes.asstring('size')}")
                print(f"   removable: {device.attributes.asstring('removable')}")
                print(f"   ro (только чтение): {device.attributes.asstring('ro')}")
            except Exception as e:
                print(f"   Ошибка чтения атрибутов: {e}")
            
            # Показываем только первую флешку
            break
    else:
        print("\n⚠️  USB-флешки не найдены")
    
    print("\n")


# ============================================================================
# ПРИМЕР 5: Работа с разделами на флешке
# ============================================================================

def primer_5_razdely():
    """
    У флешки могут быть разделы (как /dev/sda1, /dev/sda2).
    Покажем, как их найти.
    """
    print("=" * 70)
    print("ПРИМЕР 5: Разделы на устройстве")
    print("=" * 70)
    
    context = pyudev.Context()
    
    # Ищем USB-диск
    for device in context.list_devices(subsystem='block', DEVTYPE='disk'):
        if device.get('ID_BUS') == 'usb':
            print(f"\n💾 Диск: {device.device_node}")
            
            # Ищем дочерние устройства (разделы)
            print("   Разделы:")
            has_partitions = False
            for child in device.children:
                if child.device_type == 'partition':
                    has_partitions = True
                    print(f"      📄 {child.device_node}")
                    
                    # Файловая система на разделе
                    fs_type = child.get('ID_FS_TYPE', 'неизвестно')
                    print(f"         Файловая система: {fs_type}")
            
            if not has_partitions:
                print("      (нет разделов)")
            
            break
    else:
        print("\n⚠️  USB-флешки не найдены")
    
    print("\n")


# ============================================================================
# ПРИМЕР 6: Мониторинг подключения/отключения устройств
# ============================================================================

def primer_6_monitoring():
    """
    Следим за подключением и отключением USB-флешек в РЕАЛЬНОМ ВРЕМЕНИ.
    Это самая крутая возможность pyudev!
    
    ВАЖНО: Программа будет работать бесконечно, пока её не остановишь (Ctrl+C)
    """
    print("=" * 70)
    print("ПРИМЕР 6: Мониторинг USB-флешек (нажми Ctrl+C для выхода)")
    print("=" * 70)
    
    context = pyudev.Context()
    
    # Создаём монитор для отслеживания событий
    monitor = pyudev.Monitor.from_netlink(context)
    
    # Фильтруем только блочные устройства (диски/флешки)
    monitor.filter_by(subsystem='block')
    
    print("\n👀 Слежу за устройствами... Подключи или отключи флешку!")
    print("   (для выхода нажми Ctrl+C)\n")
    
    try:
        # Бесконечный цикл - ждём событий
        for device in monitor:
            # device.action - это тип события:
            # 'add' - подключили устройство
            # 'remove' - отключили устройство
            # 'change' - что-то изменилось
            
            action = device.action
            
            # Интересуют только USB-устройства
            if device.get('ID_BUS') == 'usb':
                
                if action == 'add':
                    print(f"✅ ПОДКЛЮЧИЛИ: {device.device_node}")
                    print(f"   Модель: {device.get('ID_MODEL', 'Неизвестно')}")
                    print(f"   Время: {time.strftime('%H:%M:%S')}\n")
                
                elif action == 'remove':
                    print(f"❌ ОТКЛЮЧИЛИ: {device.sys_name}")
                    print(f"   Время: {time.strftime('%H:%M:%S')}\n")
                
                elif action == 'change':
                    print(f"🔄 ИЗМЕНЕНИЕ: {device.device_node}")
                    print(f"   Время: {time.strftime('%H:%M:%S')}\n")
    
    except KeyboardInterrupt:
        print("\n\n👋 Мониторинг остановлен!")


# ============================================================================
# ПРИМЕР 7: Поиск конкретного устройства по пути
# ============================================================================

def primer_7_konkretnoye_ustroystvo():
    """
    Если знаешь путь к устройству (например, /dev/sda), 
    можно получить о нём информацию напрямую.
    """
    print("=" * 70)
    print("ПРИМЕР 7: Получение информации о конкретном устройстве")
    print("=" * 70)
    
    context = pyudev.Context()
    
    # Попробуем найти /dev/sda (если он есть)
    try:
        device = pyudev.Devices.from_device_file(context, '/dev/sda')
        
        print(f"\n✅ Устройство /dev/sda найдено!")
        print(f"   Модель: {device.get('ID_MODEL', 'Неизвестно')}")
        print(f"   Тип: {device.device_type}")
        print(f"   Размер: {device.attributes.asstring('size')} секторов")
    
    except Exception as e:
        print(f"\n⚠️  Устройство /dev/sda не найдено или ошибка: {e}")
        print("   (это нормально, если у тебя нет такого диска)")
    
    print("\n")


# ============================================================================
# ГЛАВНАЯ ФУНКЦИЯ - запуск всех примеров
# ============================================================================

def main():
    """
    Запускаем все примеры по очереди.
    Можешь закомментировать ненужные, чтобы запустить только один.
    """
    print("\n")
    print("🐍 PyUdev - Учебные примеры для начинающих")
    print("=" * 70)
    print("Эти примеры покажут, как работать с устройствами в Linux")
    print("=" * 70)
    print("\n")
    
    # Запускаем примеры
    primer_1_osnovy()
    primer_2_usb_devices()
    primer_3_usb_fleshki()
    primer_4_podrobnaya_info()
    primer_5_razdely()
    primer_7_konkretnoye_ustroystvo()
    
    # Мониторинг запускаем отдельно (он бесконечный)
    # Раскомментируй следующую строку, если хочешь протестировать:
    #primer_6_monitoring()
    
    print("=" * 70)
    print("✅ Все примеры завершены!")
    print("=" * 70)
    print("\nЧтобы запустить мониторинг, раскомментируй строку:")
    print("   # primer_6_monitoring()")
    print("в функции main() и запусти программу снова.\n")


if __name__ == "__main__":
    main()
