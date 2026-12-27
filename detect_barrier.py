#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""تشخیص راهبند پارکینگ متصل به USB و خواندن اختیاری وضعیت آن.

این برنامه به‌صورت پیش‌فرض فقط شناسایی می‌کند و هیچ فرمان باز/بسته‌ای ارسال
نمی‌کند. خواندن وضعیت فقط با پروتکل Modbus RTU (خواندن رجیستر، بدون نوشتن)
و زمانی انجام می‌شود که کاربر آن را با --protocol modbus-rtu فعال کند.
"""

from __future__ import annotations

import argparse
import logging
import struct
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

VERSION = "1.0.0"
SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_LOG_FILE = SCRIPT_DIR / "barrier.log"

# =============================================================================
# 1) بخش تنظیمات دستگاه راهبند - این مقادیر را با اطلاعات واقعی جایگزین کنید
# =============================================================================
# اگر VID/PID را می‌دانید، مثلا: DEFAULT_VID = 0x1A86 و DEFAULT_PID = 0x7523
# اگر نمی‌دانید، None بگذارید تا برنامه همه گزینه‌ها را نشان دهد.
DEFAULT_VID: Optional[int] = None
DEFAULT_PID: Optional[int] = None

# شماره سریال دقیق دستگاه راهبند (در صورت وجود)، مثلا "ABC12345"
DEFAULT_SERIAL: Optional[str] = None

# چند کلمه از نام سازنده/محصول دستگاه؛ مثلا ("Barrier", "Parking")
DEFAULT_NAME_KEYWORDS: Tuple[str, ...] = ()

# نام پورت دقیق؛ مثلا "COM3" در ویندوز یا "/dev/ttyUSB0" در لینوکس
DEFAULT_PORT: Optional[str] = None

# "none" = فقط شناسایی (پیش‌فرض و ایمن) | "modbus-rtu" = خواندن فقط‌خواندنی رجیستر
DEFAULT_PROTOCOL = "none"

# تنظیمات Modbus RTU (فقط وقتی DEFAULT_PROTOCOL = "modbus-rtu" معنی دارد)
DEFAULT_SLAVE_ID = 1
DEFAULT_MODBUS_FUNCTION = 3          # 3 = Read Holding Registers | 4 = Read Input Registers
DEFAULT_REGISTER: Optional[int] = None  # آدرس رجیستر وضعیت؛ مثلا 0x0000 یا 100
DEFAULT_BAUDRATE = 9600
DEFAULT_BYTESIZE = 8
DEFAULT_PARITY = "N"                 # N, E, O
DEFAULT_STOPBITS = 1.0               # 1, 1.5, 2
DEFAULT_TIMEOUT = 1.0                # ثانیه
# نقشه مقادیر خام رجیستر به وضعیت؛ مثلا "0=moving,1=open,2=closed"
DEFAULT_STATUS_MAP = ""

DEFAULT_INTERVAL = 2.0               # فاصله بررسی در حالت --watch (ثانیه)

# =============================================================================
# 2) بارگذاری کتابخانه‌ها (در صورت نبودن، برنامه باید بدون کرش ادامه دهد)
# =============================================================================
try:
    import usb.core
    import usb.util

    _USB_IMPORT_ERROR: Optional[str] = None
except ImportError as exc:  # pyusb نصب نیست
    usb = None  # type: ignore[assignment]
    _USB_IMPORT_ERROR = str(exc)

try:
    import libusb_package
except ImportError:  # libusb-package اختیاری است؛ libusb سیستمی هم قابل استفاده است
    libusb_package = None  # type: ignore[assignment]

try:
    import serial
    from serial.tools import list_ports

    _SERIAL_IMPORT_ERROR: Optional[str] = None
except ImportError as exc:  # pyserial نصب نیست
    serial = None  # type: ignore[assignment]
    list_ports = None  # type: ignore[assignment]
    _SERIAL_IMPORT_ERROR = str(exc)


# =============================================================================
# 3) مدل‌های داده و ثابت‌های وضعیت
# =============================================================================
STATE_LABELS: Dict[str, str] = {
    "open": "باز",
    "closed": "بسته",
    "moving": "در حال حرکت",
    "unknown": "نامشخص",
}

_STATE_ALIASES: Dict[str, str] = {
    "open": "open",
    "باز": "open",
    "closed": "closed",
    "بسته": "closed",
    "moving": "moving",
    "حرکت": "moving",
    "در حال حرکت": "moving",
    "unknown": "unknown",
    "نامشخص": "unknown",
}


@dataclass(frozen=True)
class UsbDeviceInfo:
    vid: int
    pid: int
    bus: Optional[int]
    address: Optional[int]
    manufacturer: Optional[str]
    product: Optional[str]
    serial_number: Optional[str]
    device_class: Optional[int]

    def unique_key(self) -> str:
        return "{}:{}@{}:{}:{}".format(
            format_vid_pid(self.vid, self.pid),
            self.bus if self.bus is not None else "?",
            self.address if self.address is not None else "?",
            self.serial_number or "-",
            self.device_class if self.device_class is not None else "?",
        )


@dataclass(frozen=True)
class SerialPortInfo:
    device: str
    name: str
    description: Optional[str]
    hwid: Optional[str]
    vid: Optional[int]
    pid: Optional[int]
    serial_number: Optional[str]
    manufacturer: Optional[str]
    product: Optional[str]
    interface: Optional[str]
    location: Optional[str]


@dataclass
class DeviceCandidate:
    key: str
    serial_port: Optional[SerialPortInfo] = None
    usb_device: Optional[UsbDeviceInfo] = None


@dataclass
class Discovery:
    usb_devices: List[UsbDeviceInfo]
    serial_ports: List[SerialPortInfo]
    warnings: List[str]


@dataclass
class Criteria:
    vid: Optional[int] = None
    pid: Optional[int] = None
    serial: Optional[str] = None
    port: Optional[str] = None
    name_keywords: Tuple[str, ...] = ()

    def has_any(self) -> bool:
        return (
            self.vid is not None
            or self.pid is not None
            or bool(self.serial and self.serial.strip())
            or bool(self.port and self.port.strip())
            or any(keyword.strip() for keyword in self.name_keywords)
        )

    def describe(self) -> str:
        parts: List[str] = []
        if self.vid is not None or self.pid is not None:
            parts.append("VID:PID={}".format(format_vid_pid(self.vid, self.pid)))
        if self.serial and self.serial.strip():
            parts.append("سریال={}".format(self.serial.strip()))
        if self.port and self.port.strip():
            parts.append("پورت={}".format(self.port.strip()))
        keywords = [keyword.strip() for keyword in self.name_keywords if keyword.strip()]
        if keywords:
            parts.append("نام شامل={}".format(" یا ".join(keywords)))
        if not parts:
            return "بدون معیار (فقط فهرست یا انتخاب تعاملی)"
        return "، ".join(parts)


@dataclass
class StatusReading:
    state: str = "unknown"
    detail: str = ""
    raw_value: Optional[int] = None
    error: Optional[str] = None


@dataclass
class SelectionPin:
    """دستگاه انتخاب‌شده کاربر برای پیگیری در حالت پایش."""

    key: str
    port_device: Optional[str]
    vid: Optional[int]
    pid: Optional[int]
    serial: Optional[str]
    identity_unique: bool


@dataclass
class DetectionOutcome:
    state: str  # found | not_found | ambiguous | no_criteria
    discovery: Discovery
    candidates: List[DeviceCandidate]
    criteria: Criteria
    candidate: Optional[DeviceCandidate] = None
    matches: List[DeviceCandidate] = field(default_factory=list)
    selected_by_user: bool = False
    message: str = ""
    reading: Optional[StatusReading] = None


class StatusReadError(Exception):
    """خطای پروتکل هنگام خواندن وضعیت (نه خطای باز/بسته کردن)."""


# =============================================================================
# 4) ابزارهای متنی و فهرست‌گیری
# =============================================================================
def format_vid_pid(vid: Optional[int], pid: Optional[int]) -> str:
    vid_text = "{:04x}".format(vid) if vid is not None else "----"
    pid_text = "{:04x}".format(pid) if pid is not None else "----"
    return "{}:{}".format(vid_text, pid_text)


def _clean_text(value: Any) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    if not text or text.lower() == "n/a":
        return None
    return text


def _safe_attr(obj: Any, name: str) -> Any:
    try:
        return getattr(obj, name, None)
    except Exception:
        return None


def _safe_int(value: Any) -> Optional[int]:
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _same_text(left: Optional[str], right: Optional[str]) -> bool:
    if not left or not right:
        return False
    return left.strip().casefold() == right.strip().casefold()


def _usb_string(device: Any, attr: str) -> Optional[str]:
    """خواندن رشته USB با تحمل خطای دسترسی/درایور."""
    try:
        value = getattr(device, attr, None)
    except Exception:
        return None
    return _clean_text(value)


def list_usb_devices() -> Tuple[List[UsbDeviceInfo], List[str]]:
    warnings: List[str] = []
    devices: List[UsbDeviceInfo] = []

    if usb is None:
        warnings.append(
            "کتابخانه pyusb نصب نیست ({}); فهرست USB در دسترس نیست. "
            "اجرا کنید: pip install -r requirements.txt".format(_USB_IMPORT_ERROR)
        )
        return devices, warnings

    try:
        raw_devices = None
        if libusb_package is not None:
            try:
                raw_devices = libusb_package.find(find_all=True)
            except Exception:
                raw_devices = None
        if raw_devices is None:
            raw_devices = usb.core.find(find_all=True)

        for device in raw_devices or []:
            vid = _safe_int(_safe_attr(device, "idVendor"))
            pid = _safe_int(_safe_attr(device, "idProduct"))
            if vid is None or pid is None:
                continue
            devices.append(
                UsbDeviceInfo(
                    vid=vid,
                    pid=pid,
                    bus=_safe_int(_safe_attr(device, "bus")),
                    address=_safe_int(_safe_attr(device, "address")),
                    manufacturer=_usb_string(device, "manufacturer"),
                    product=_usb_string(device, "product"),
                    serial_number=_usb_string(device, "serial_number"),
                    device_class=_safe_int(_safe_attr(device, "bDeviceClass")),
                )
            )
    except Exception as exc:
        warnings.append(
            "خطا در فهرست‌گیری USB ({}: {}). "
            "در ویندوز نصب libusb-package و درایور WinUSB را بررسی کنید. "
            "در لینوکس ممکن است به دسترسی udev یا sudo نیاز باشد.".format(
                type(exc).__name__, str(exc) or repr(exc)
            )
        )

    return devices, warnings


def list_serial_ports_safe() -> Tuple[List[SerialPortInfo], List[str]]:
    warnings: List[str] = []
    ports: List[SerialPortInfo] = []

    if serial is None or list_ports is None:
        warnings.append(
            "کتابخانه pyserial نصب نیست ({}); فهرست پورت‌های سریال در دسترس نیست. "
            "اجرا کنید: pip install -r requirements.txt".format(_SERIAL_IMPORT_ERROR)
        )
        return ports, warnings

    try:
        raw_ports = list(list_ports.comports())
    except Exception as exc:
        warnings.append(
            "خطا در فهرست‌گیری پورت‌های سریال ({}: {}).".format(
                type(exc).__name__, str(exc) or repr(exc)
            )
        )
        return ports, warnings

    for port in raw_ports:
        device = _clean_text(_safe_attr(port, "device"))
        if not device:
            continue
        ports.append(
            SerialPortInfo(
                device=device,
                name=_clean_text(_safe_attr(port, "name")) or device,
                description=_clean_text(_safe_attr(port, "description")),
                hwid=_clean_text(_safe_attr(port, "hwid")),
                vid=_safe_int(_safe_attr(port, "vid")),
                pid=_safe_int(_safe_attr(port, "pid")),
                serial_number=_clean_text(_safe_attr(port, "serial_number")),
                manufacturer=_clean_text(_safe_attr(port, "manufacturer")),
                product=_clean_text(_safe_attr(port, "product")),
                interface=_clean_text(_safe_attr(port, "interface")),
                location=_clean_text(_safe_attr(port, "location")),
            )
        )

    return ports, warnings


def discover() -> Discovery:
    usb_devices, usb_warnings = list_usb_devices()
    serial_ports, serial_warnings = list_serial_ports_safe()
    return Discovery(
        usb_devices=usb_devices,
        serial_ports=serial_ports,
        warnings=usb_warnings + serial_warnings,
    )


# =============================================================================
# 5) ساخت گزینه‌ها، توضیح نوع دستگاه و تطبیق معیارها
# =============================================================================
def _usb_texts(usb_device: Optional[UsbDeviceInfo]) -> List[str]:
    if usb_device is None:
        return []
    return [text for text in (usb_device.manufacturer, usb_device.product) if text]


def _port_texts(port: Optional[SerialPortInfo]) -> List[str]:
    if port is None:
        return []
    return [
        text
        for text in (
            port.description,
            port.product,
            port.manufacturer,
            port.interface,
            port.name,
        )
        if text
    ]


def _looks_like_relay(texts: Sequence[str]) -> bool:
    for text in texts:
        folded = text.casefold()
        if "relay" in folded or "رله" in folded:
            return True
    return False


def usb_kind_hint(usb_device: UsbDeviceInfo) -> str:
    texts = _usb_texts(usb_device)
    if _looks_like_relay(texts):
        return (
            "USB Relay یا دستگاه رله‌ای (بر اساس نام) — خواندن وضعیت رله به پروتکل آن نیاز دارد؛ "
            "هیچ فرمانی ارسال نمی‌شود."
        )
    if usb_device.device_class == 9:
        return "USB Hub (کلاس 9) — احتمالاً راهبند نیست."
    if usb_device.device_class == 3:
        return (
            "USB HID (کلاس 3) — خواندن وضعیت نیاز به پروتکل گزارش HID دارد؛ "
            "با پروتکل فعلی پشتیبانی نمی‌شود."
        )
    return (
        "USB بدون پورت سریال شناسایی‌شده — با پروتکل فعلی، وضعیت آن خوانده نمی‌شود."
    )


def serial_kind_hint(
    port: SerialPortInfo, linked_usb: Optional[UsbDeviceInfo] = None
) -> str:
    texts = _port_texts(port)
    if _looks_like_relay(texts):
        return (
            "USB Relay/Serial (بر اساس نام) — فقط شناسایی؛ خواندن وضعیت رله نیاز به پروتکل رله دارد "
            "و هیچ فرمانی ارسال نمی‌شود."
        )
    if port.vid is not None and port.pid is not None:
        return "پورت سریال USB (USB-to-Serial) — پروتکل راهبند از روی VID/PID معلوم نمی‌شود."
    if linked_usb is not None:
        return "پورت سریال متصل به USB — پروتکل راهبند نامشخص است."
    return "پورت سریال — نوع اتصال و پروتکل نامشخص است."


def _find_linked_usb(
    port: SerialPortInfo, usb_devices: Sequence[UsbDeviceInfo]
) -> Optional[UsbDeviceInfo]:
    """پیدا کردن دستگاه USB متناظر با یک پورت سریال، فقط برای نمایش اطلاعات."""
    if port.vid is None or port.pid is None:
        return None
    matches = [
        usb_device
        for usb_device in usb_devices
        if usb_device.vid == port.vid and usb_device.pid == port.pid
    ]
    if not matches:
        return None

    if port.serial_number:
        exact = [
            usb_device
            for usb_device in matches
            if _same_text(usb_device.serial_number, port.serial_number)
        ]
        if exact:
            return exact[0]
        if any(usb_device.serial_number for usb_device in matches):
            return None

    if len(matches) == 1:
        return matches[0]
    return None


def build_candidates(discovery: Discovery) -> List[DeviceCandidate]:
    """ساخت گزینه‌های قابل انتخاب: هر پورت سریال + USBهای بدون پورت سریال."""
    candidates: List[DeviceCandidate] = []
    linked_usb_keys = set()

    for port in discovery.serial_ports:
        linked_usb = _find_linked_usb(port, discovery.usb_devices)
        if linked_usb is not None:
            linked_usb_keys.add(linked_usb.unique_key())
        candidates.append(
            DeviceCandidate(
                key="serial:{}".format(port.device),
                serial_port=port,
                usb_device=linked_usb,
            )
        )

    for usb_device in discovery.usb_devices:
        if usb_device.unique_key() in linked_usb_keys:
            continue
        candidates.append(
            DeviceCandidate(
                key="usb:{}".format(usb_device.unique_key()),
                serial_port=None,
                usb_device=usb_device,
            )
        )

    return candidates


def candidate_title(candidate: DeviceCandidate) -> str:
    port = candidate.serial_port
    if port is not None:
        parts = [port.device]
        if port.vid is not None or port.pid is not None:
            parts.append("USB {}".format(format_vid_pid(port.vid, port.pid)))
        name = port.product or port.description
        if name:
            parts.append(name)
        if port.serial_number:
            parts.append("سریال={}".format(port.serial_number))
        return " | ".join(parts)

    usb_device = candidate.usb_device
    if usb_device is None:
        return candidate.key
    parts = ["USB {}".format(format_vid_pid(usb_device.vid, usb_device.pid))]
    name = " ".join(text for text in _usb_texts(usb_device) if text)
    if name:
        parts.append(name)
    if usb_device.serial_number:
        parts.append("سریال={}".format(usb_device.serial_number))
    parts.append(
        "Bus={} Addr={}".format(
            usb_device.bus if usb_device.bus is not None else "?",
            usb_device.address if usb_device.address is not None else "?",
        )
    )
    return " | ".join(parts)


def candidate_short(candidate: DeviceCandidate) -> str:
    port = candidate.serial_port
    if port is not None:
        name = port.product or port.description
        if name:
            return "{} ({}, {})".format(
                port.device, format_vid_pid(port.vid, port.pid), name
            )
        return "{} ({})".format(port.device, format_vid_pid(port.vid, port.pid))

    usb_device = candidate.usb_device
    if usb_device is None:
        return candidate.key
    name = (
        (usb_device.product if usb_device else None)
        or (usb_device.manufacturer if usb_device else None)
        or "USB"
    )
    return "USB {} ({})".format(format_vid_pid(usb_device.vid, usb_device.pid), name)


def candidate_hint(candidate: DeviceCandidate) -> str:
    if candidate.serial_port is not None:
        return serial_kind_hint(candidate.serial_port, candidate.usb_device)
    if candidate.usb_device is not None:
        return usb_kind_hint(candidate.usb_device)
    return "نوع دستگاه نامشخص است."


def candidate_name_texts(candidate: DeviceCandidate) -> List[str]:
    return _port_texts(candidate.serial_port) + _usb_texts(candidate.usb_device)


def candidate_vid_pid_pairs(candidate: DeviceCandidate) -> List[Tuple[Optional[int], Optional[int]]]:
    pairs: List[Tuple[Optional[int], Optional[int]]] = []
    port = candidate.serial_port
    if port is not None and (port.vid is not None or port.pid is not None):
        pairs.append((port.vid, port.pid))
    usb_device = candidate.usb_device
    if usb_device is not None:
        pairs.append((usb_device.vid, usb_device.pid))
    return pairs


def candidate_serials(candidate: DeviceCandidate) -> List[str]:
    serials: List[str] = []
    if candidate.serial_port is not None and candidate.serial_port.serial_number:
        serials.append(candidate.serial_port.serial_number)
    if candidate.usb_device is not None and candidate.usb_device.serial_number:
        serials.append(candidate.usb_device.serial_number)
    return serials


def candidate_matches(candidate: DeviceCandidate, criteria: Criteria) -> bool:
    # اگر چند نوع معیار با هم داده شوند، دستگاه باید همه آن‌ها را داشته باشد.
    # برای چند --name، داشتن حداقل یکی از نام‌ها کافی است.
    checked_any = False

    if criteria.vid is not None or criteria.pid is not None:
        checked_any = True
        id_matches = False
        for vid, pid in candidate_vid_pid_pairs(candidate):
            if criteria.vid is not None and vid != criteria.vid:
                continue
            if criteria.pid is not None and pid != criteria.pid:
                continue
            id_matches = True
            break
        if not id_matches:
            return False

    if criteria.serial and criteria.serial.strip():
        checked_any = True
        target = criteria.serial.strip().casefold()
        if not any(
            serial.strip().casefold() == target
            for serial in candidate_serials(candidate)
        ):
            return False

    if criteria.port and criteria.port.strip():
        checked_any = True
        target = criteria.port.strip().casefold()
        port = candidate.serial_port
        if port is None or port.device.strip().casefold() != target:
            return False

    keywords = [
        keyword.strip().casefold()
        for keyword in criteria.name_keywords
        if keyword.strip()
    ]
    if keywords:
        checked_any = True
        texts = candidate_name_texts(candidate)
        if not any(
            needle in text.casefold() for needle in keywords for text in texts
        ):
            return False

    return checked_any


def _has_identity(
    candidate: DeviceCandidate,
    vid: Optional[int],
    pid: Optional[int],
    serial: Optional[str],
) -> bool:
    """تطبیق دقیق هویت USB/سریال (برای پیگیری دستگاه انتخاب‌شده)."""
    sources: List[Tuple[Optional[int], Optional[int], Optional[str]]] = []
    if candidate.serial_port is not None:
        sources.append(
            (
                candidate.serial_port.vid,
                candidate.serial_port.pid,
                candidate.serial_port.serial_number,
            )
        )
    if candidate.usb_device is not None:
        sources.append(
            (
                candidate.usb_device.vid,
                candidate.usb_device.pid,
                candidate.usb_device.serial_number,
            )
        )

    for source_vid, source_pid, source_serial in sources:
        checked = False
        if vid is not None:
            checked = True
            if source_vid != vid:
                continue
        if pid is not None:
            checked = True
            if source_pid != pid:
                continue
        if serial:
            checked = True
            if (source_serial or "").strip().casefold() != serial.strip().casefold():
                continue
        if checked:
            return True
    return False


def make_pin(candidate: DeviceCandidate, all_candidates: Sequence[DeviceCandidate]) -> SelectionPin:
    port = candidate.serial_port
    usb_device = candidate.usb_device

    port_device = port.device if port is not None else None
    vid: Optional[int] = None
    pid: Optional[int] = None
    device_serial: Optional[str] = None

    if port is not None:
        vid = port.vid
        pid = port.pid
        device_serial = port.serial_number
    if usb_device is not None:
        if vid is None:
            vid = usb_device.vid
        if pid is None:
            pid = usb_device.pid
        if not device_serial:
            device_serial = usb_device.serial_number

    has_identity = vid is not None or pid is not None or bool(device_serial)
    identity_unique = has_identity and (
        sum(
            1
            for other in all_candidates
            if _has_identity(other, vid, pid, device_serial)
        )
        == 1
    )

    return SelectionPin(
        key=candidate.key,
        port_device=port_device,
        vid=vid,
        pid=pid,
        serial=device_serial,
        identity_unique=identity_unique,
    )


# =============================================================================
# 6) نمایش فهرست‌ها، انتخاب کاربر و تشخیص
# =============================================================================
def print_inventory(discovery: Discovery) -> None:
    print("=" * 76)
    print("فهرست دستگاه‌های USB و پورت‌های سریال")
    print("=" * 76)

    for warning in discovery.warnings:
        print("هشدار: {}".format(warning))

    print()
    print("--- دستگاه‌های USB ({}) ---".format(len(discovery.usb_devices)))
    if not discovery.usb_devices:
        print("  (هیچ دستگاه USB پیدا نشد)")
    for index, usb_device in enumerate(discovery.usb_devices, start=1):
        print(
            "  [U{}] VID:PID={} | Bus={} Addr={}".format(
                index,
                format_vid_pid(usb_device.vid, usb_device.pid),
                usb_device.bus if usb_device.bus is not None else "?",
                usb_device.address if usb_device.address is not None else "?",
            )
        )
        print(
            "       نام: {} | سازنده: {} | سریال: {}".format(
                usb_device.product or "—",
                usb_device.manufacturer or "—",
                usb_device.serial_number or "—",
            )
        )
        print("       نوع تقریبی: {}".format(usb_kind_hint(usb_device)))

    print()
    print("--- پورت‌های سریال ({}) ---".format(len(discovery.serial_ports)))
    if not discovery.serial_ports:
        print("  (هیچ پورت سریالی پیدا نشد)")
    for index, port in enumerate(discovery.serial_ports, start=1):
        linked_usb = _find_linked_usb(port, discovery.usb_devices)
        print("  [S{}] {} | VID:PID={}".format(index, port.device, format_vid_pid(port.vid, port.pid)))
        print(
            "       توضیح: {} | محصول: {} | سازنده: {} | سریال: {}".format(
                port.description or "—",
                port.product or "—",
                port.manufacturer or "—",
                port.serial_number or "—",
            )
        )
        print("       HWID: {} | Location: {}".format(port.hwid or "—", port.location or "—"))
        print("       نوع تقریبی: {}".format(serial_kind_hint(port, linked_usb)))


def ask_candidate(
    candidates: Sequence[DeviceCandidate], heading: str
) -> Optional[DeviceCandidate]:
    if not candidates:
        return None

    print()
    print(heading)
    for index, candidate in enumerate(candidates, start=1):
        print("  [{}] {}".format(index, candidate_title(candidate)))
        print("      نوع تقریبی: {}".format(candidate_hint(candidate)))
    print("  [0] هیچ‌کدام / انصراف")

    while True:
        try:
            raw = input(
                "شماره دستگاه راهبند را وارد کنید [0-{}]: ".format(len(candidates))
            ).strip()
        except EOFError:
            print()
            return None

        if raw in ("", "0"):
            return None
        try:
            number = int(raw)
        except ValueError:
            print("لطفا یک شماره معتبر وارد کنید.")
            continue
        if 1 <= number <= len(candidates):
            return candidates[number - 1]
        print("شماره باید بین 1 و {} باشد.".format(len(candidates)))


def _pin_matches(
    candidates: Sequence[DeviceCandidate], pin: SelectionPin
) -> List[DeviceCandidate]:
    # 1) نام پورت قبلی (اگر هنوز همان دستگاه باشد)
    if pin.port_device:
        port_matches = [
            candidate
            for candidate in candidates
            if candidate.serial_port is not None
            and candidate.serial_port.device.strip().casefold()
            == pin.port_device.strip().casefold()
        ]
        has_identity = (
            pin.vid is not None or pin.pid is not None or bool(pin.serial)
        )
        for candidate in port_matches:
            if not has_identity or _has_identity(candidate, pin.vid, pin.pid, pin.serial):
                return [candidate]

    # 2) اگر در زمان انتخاب، هویت USB/سریال یکتا بود، پورت عوض‌شده را هم پیدا کن
    if pin.identity_unique:
        identity_matches = [
            candidate
            for candidate in candidates
            if _has_identity(candidate, pin.vid, pin.pid, pin.serial)
        ]
        return identity_matches

    # 3) برای USB بدون پورت سریال که هویت یکتایی ندارد، همان Bus/Address قبلی
    key_matches = [
        candidate
        for candidate in candidates
        if candidate.serial_port is None and candidate.key == pin.key
    ]
    return key_matches


def resolve_candidate(
    criteria: Criteria,
    candidates: Sequence[DeviceCandidate],
    *,
    allow_prompt: bool,
    discovery: Optional[Discovery] = None,
    pin: Optional[SelectionPin] = None,
) -> DetectionOutcome:
    """انتخاب دستگاه راهبند از روی معیارها، انتخاب کاربر یا دستگاه پین‌شده."""
    report_discovery = discovery or Discovery([], [], [])
    candidate_list = list(candidates)

    def make_outcome(
        state: str,
        *,
        candidate: Optional[DeviceCandidate] = None,
        matches: Optional[List[DeviceCandidate]] = None,
        selected_by_user: bool = False,
        message: str = "",
    ) -> DetectionOutcome:
        return DetectionOutcome(
            state=state,
            discovery=report_discovery,
            candidates=candidate_list,
            criteria=criteria,
            candidate=candidate,
            matches=matches or [],
            selected_by_user=selected_by_user,
            message=message,
        )

    if pin is not None:
        pinned_matches = _pin_matches(candidate_list, pin)
        if len(pinned_matches) == 1:
            return make_outcome(
                "found", candidate=pinned_matches[0], matches=pinned_matches, selected_by_user=True
            )
        if len(pinned_matches) > 1:
            return make_outcome(
                "ambiguous",
                matches=pinned_matches,
                message="چند دستگاه با مشخصات دستگاه انتخاب‌شده منطبق‌اند.",
            )
        return make_outcome(
            "not_found",
            message="دستگاه انتخاب‌شده در حال حاضر در دسترس نیست؛ برنامه دوباره تلاش می‌کند.",
        )

    if not criteria.has_any():
        if allow_prompt and candidate_list:
            selected = ask_candidate(
                candidate_list,
                "معیار شناسایی تنظیم نشده است. دستگاه راهبند را از فهرست انتخاب کنید:",
            )
            if selected is not None:
                return make_outcome(
                    "found", candidate=selected, matches=[selected], selected_by_user=True
                )
            return make_outcome(
                "no_criteria",
                message="دستگاهی انتخاب نشد.",
            )
        if not candidate_list:
            return make_outcome(
                "no_criteria",
                message="هیچ دستگاه USB یا پورت سریالی پیدا نشد.",
            )
        return make_outcome(
            "no_criteria",
            message=(
                "معیار شناسایی تنظیم نشده است. با --list فهرست را ببینید و "
                "--port / --vid / --pid / --serial / --name بدهید، یا برنامه را در ترمینال تعاملی اجرا کنید."
            ),
        )

    matches = [
        candidate for candidate in candidate_list if candidate_matches(candidate, criteria)
    ]

    if len(matches) == 1:
        return make_outcome("found", candidate=matches[0], matches=matches)

    if len(matches) > 1:
        if allow_prompt:
            selected = ask_candidate(
                matches,
                "{} دستگاه با معیارها منطبق شد. راهبند را انتخاب کنید:".format(len(matches)),
            )
            if selected is not None:
                return make_outcome(
                    "found", candidate=selected, matches=[selected], selected_by_user=True
                )
            return make_outcome(
                "ambiguous",
                matches=matches,
                message=(
                    "{} دستگاه با معیارها منطبق بود و دستگاهی انتخاب نشد. "
                    "برای دقیق‌تر شدن، --port یا --serial بدهید.".format(len(matches))
                ),
            )
        return make_outcome(
            "ambiguous",
            matches=matches,
            message=(
                "{} دستگاه با معیارها منطبق شدند و دستگاه قطعی مشخص نیست. "
                "برای دقیق‌تر شدن، --port یا --serial بدهید.".format(len(matches))
            ),
        )

    return make_outcome(
        "not_found",
        message="هیچ دستگاه USB یا پورت سریالی با معیارهای داده‌شده منطبق نشد.",
    )


# =============================================================================
# 7) خواندن وضعیت (فقط‌خواندنی) - پیش‌فرض: فقط شناسایی
# =============================================================================
def modbus_crc16(data: bytes) -> int:
    """محاسبه CRC16 مودباس (چندجمله‌ای 0xA001)."""
    crc = 0xFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            if crc & 0x0001:
                crc = (crc >> 1) ^ 0xA001
            else:
                crc >>= 1
    return crc & 0xFFFF


def _read_exact(port: Any, size: int, timeout: float) -> bytes:
    data = bytearray()
    deadline = time.monotonic() + timeout
    old_timeout = getattr(port, "timeout", None)
    try:
        while len(data) < size:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            # خواندن کوتاه، تا پایان مهلت کلی دقیق‌تر رعایت شود.
            port.timeout = min(max(remaining, 0.01), 0.1)
            chunk = port.read(size - len(data))
            if chunk:
                data.extend(chunk)
        return bytes(data)
    finally:
        try:
            port.timeout = old_timeout
        except Exception:
            pass


def _modbus_read_register(
    port_name: str,
    *,
    slave_id: int,
    function: int,
    register: int,
    baudrate: int,
    bytesize: int,
    parity: str,
    stopbits: float,
    timeout: float,
) -> int:
    """ارسال فقط درخواست خواندن (تابع 3 یا 4) و برگرداندن مقدار یک رجیستر 16 بیتی."""
    if serial is None:
        raise StatusReadError("کتابخانه pyserial نصب نیست.")
    if function not in (3, 4):
        raise StatusReadError("کد تابع Modbus باید 3 یا 4 باشد (فقط خواندن).")

    payload = struct.pack(">BBHH", slave_id, function, register, 1)
    request = payload + struct.pack("<H", modbus_crc16(payload))

    with serial.Serial(
        port=port_name,
        baudrate=baudrate,
        bytesize=bytesize,
        parity=parity,
        stopbits=stopbits,
        timeout=timeout,
        write_timeout=timeout,
    ) as connection:
        connection.reset_input_buffer()
        connection.write(request)
        connection.flush()

        head = _read_exact(connection, 2, timeout)
        if len(head) < 2:
            raise StatusReadError(
                "پاسخ کامل نرسید (timeout). تنظیمات سریال، slave-id، register و سیم‌کشی را بررسی کنید."
            )
        if head[0] != slave_id:
            raise StatusReadError(
                "آدرس slave در پاسخ ({}) با مقدار مورد انتظار ({}) برابر نیست.".format(
                    head[0], slave_id
                )
            )

        if head[1] & 0x80:
            tail = _read_exact(connection, 3, timeout)
            frame = head + tail
            if len(frame) < 5:
                raise StatusReadError("پاسخ استثنای Modbus ناقص بود.")
            if modbus_crc16(frame[:-2]) != struct.unpack("<H", frame[-2:])[0]:
                raise StatusReadError("CRC پاسخ استثنا نامعتبر است.")
            raise StatusReadError(
                "دستگاه پاسخ استثنای Modbus داد (کد {}).".format(frame[2])
            )

        if head[1] != function:
            raise StatusReadError(
                "کد تابع در پاسخ ({}) با مقدار مورد انتظار ({}) برابر نیست.".format(
                    head[1], function
                )
            )

        count_byte = _read_exact(connection, 1, timeout)
        if len(count_byte) < 1:
            raise StatusReadError("طول داده در پاسخ Modbus دریافت نشد (timeout).")
        byte_count = count_byte[0]

        rest = _read_exact(connection, byte_count + 2, timeout)
        if len(rest) < byte_count + 2:
            raise StatusReadError("بدنه پاسخ Modbus کامل نرسید (timeout).")

        frame = head + count_byte + rest
        if modbus_crc16(frame[:-2]) != struct.unpack("<H", frame[-2:])[0]:
            raise StatusReadError("CRC پاسخ Modbus نامعتبر است.")

        if byte_count != 2:
            raise StatusReadError(
                "تعداد بایت‌های پاسخ ({}) برای یک رجیستر 16 بیتی غیرمنتظره است.".format(
                    byte_count
                )
            )

        return struct.unpack(">H", frame[3:5])[0]


def _read_modbus_status(port_name: str, args: argparse.Namespace, logger: logging.Logger) -> StatusReading:
    try:
        raw_value = _modbus_read_register(
            port_name,
            slave_id=args.slave_id,
            function=args.modbus_function,
            register=args.register,
            baudrate=args.baudrate,
            bytesize=args.bytesize,
            parity=args.parity,
            stopbits=args.stopbits,
            timeout=args.timeout,
        )
    except Exception as exc:
        detail = "خواندن وضعیت با Modbus RTU ناموفق بود: {}: {}".format(
            type(exc).__name__, str(exc) or repr(exc)
        )
        logger.warning("خواندن وضعیت ناموفق | پورت=%s | %s", port_name, detail)
        return StatusReading(
            state="unknown",
            detail=detail,
            raw_value=None,
            error=str(exc) or type(exc).__name__,
        )

    state = args.status_map_parsed.get(raw_value, "unknown")
    if raw_value in args.status_map_parsed:
        detail = "مقدار خام رجیستر: {} (طبق --status-map).".format(raw_value)
    else:
        detail = "مقدار خام رجیستر: {} (در --status-map تعریف نشده است).".format(raw_value)
    return StatusReading(state=state, detail=detail, raw_value=raw_value)


def read_barrier_status(
    candidate: DeviceCandidate, args: argparse.Namespace, logger: logging.Logger
) -> StatusReading:
    """خواندن وضعیت راهبند. پیش‌فرض هیچ داده‌ای ارسال نمی‌شود."""
    if args.protocol == "none":
        return StatusReading(
            state="unknown",
            detail=(
                "پروتکل خواندن وضعیت تنظیم نشده است؛ حالت «فقط شناسایی» فعال است و "
                "هیچ فرمانی ارسال نشد."
            ),
        )

    if args.protocol == "modbus-rtu":
        port = candidate.serial_port
        if port is None:
            return StatusReading(
                state="unknown",
                detail=(
                    "پروتکل Modbus RTU به پورت سریال نیاز دارد، اما دستگاه انتخابی پورت سریال ندارد. "
                    "هیچ فرمانی ارسال نشد."
                ),
                error="no_serial_port",
            )
        return _read_modbus_status(port.device, args, logger)

    return StatusReading(
        state="unknown",
        detail="پروتکل «{}» پشتیبانی نمی‌شود؛ هیچ فرمانی ارسال نشد.".format(args.protocol),
        error="unsupported_protocol",
    )


def send_barrier_command(
    candidate: DeviceCandidate,
    command: str,
    *,
    confirmed: bool = False,
    args: Optional[argparse.Namespace] = None,
    logger: Optional[logging.Logger] = None,
) -> bool:
    """تنها نقطه مجاز برای ارسال فرمان باز/بسته کردن راهبند.

    در این نسخه پروتکل فرمان‌دهی دستگاه مشخص نیست، بنابراین حتی با
    confirmed=True هیچ داده‌ای ارسال نمی‌شود. اگر بعدا پروتکل فرمان‌دهی اضافه
    شد، ارسال داده فقط باید در همین تابع و فقط پس از عبور از گیت confirmed باشد.
    این تابع عمدا از هیچ مسیر خودکار یا CLI صدا زده نمی‌شود.
    """
    normalized = command.strip().lower()
    if normalized not in ("open", "close"):
        raise ValueError("command باید 'open' یا 'close' باشد.")

    command_label = "باز کردن" if normalized == "open" else "بسته کردن"

    if not confirmed:
        print("ارسال فرمان رد شد: تأیید صریح کاربر لازم است.")
        if logger is not None:
            logger.warning(
                "ارسال فرمان «%s» رد شد: تأیید کاربر وجود ندارد.", command_label
            )
        return False

    print(
        "ارسال فرمان «{}» در این نسخه پیاده‌سازی نشده است؛ پروتکل فرمان‌دهی دستگاه مشخص نیست. "
        "هیچ داده‌ای ارسال نشد.".format(command_label)
    )
    if logger is not None:
        logger.warning(
            "ارسال فرمان «%s» درخواست شد، اما پروتکل فرمان‌دهی پیاده‌سازی نشده است؛ چیزی ارسال نشد.",
            command_label,
        )
    return False


# =============================================================================
# 8) گزارش‌گیری و لاگ
# =============================================================================
def state_label(state: str) -> str:
    return STATE_LABELS.get(state, "نامشخص")


def log_discovery(discovery: Discovery, logger: logging.Logger) -> None:
    logger.info(
        "فهرست‌گیری: %d دستگاه USB، %d پورت سریال",
        len(discovery.usb_devices),
        len(discovery.serial_ports),
    )
    for warning in discovery.warnings:
        logger.warning("هشدار فهرست‌گیری: %s", warning)


def log_outcome(outcome: DetectionOutcome, logger: logging.Logger) -> None:
    candidate = outcome.candidate
    if candidate is not None:
        reading = outcome.reading or StatusReading()
        logger.info(
            "راهبند پیدا شد | دستگاه=%s | مبنا=%s | وضعیت=%s | خام=%s | توضیح=%s",
            candidate_title(candidate),
            "انتخاب کاربر" if outcome.selected_by_user else "منطبق با معیارها",
            reading.state,
            reading.raw_value if reading.raw_value is not None else "-",
            reading.detail or "-",
        )
    else:
        logger.info(
            "راهبند پیدا نشد | حالت=%s | دلیل=%s",
            outcome.state,
            outcome.message,
        )


def print_outcome(outcome: DetectionOutcome) -> None:
    candidate = outcome.candidate
    print()
    if candidate is not None:
        reading = outcome.reading or StatusReading(
            state="unknown", detail="وضعیت خوانده نشد."
        )
        print("نتیجه: راهبند پیدا شد")
        print("  دستگاه: {}".format(candidate_title(candidate)))
        print(
            "  مبنای شناسایی: {}".format(
                "انتخاب کاربر" if outcome.selected_by_user else "منطبق با معیارها"
            )
        )
        print("  وضعیت فعلی: {}".format(state_label(reading.state)))
        if reading.raw_value is not None:
            print("  مقدار خام رجیستر: {}".format(reading.raw_value))
        if reading.detail:
            print("  توضیح: {}".format(reading.detail))
        return

    print("نتیجه: راهبند پیدا نشد")
    print("  دلیل: {}".format(outcome.message))
    if outcome.matches:
        print("  دستگاه‌های منطبق:")
        for matched in outcome.matches:
            print("    - {}".format(candidate_title(matched)))


def outcome_signature(outcome: DetectionOutcome) -> Tuple[Any, ...]:
    candidate = outcome.candidate
    if candidate is not None:
        reading = outcome.reading or StatusReading()
        return (
            "found",
            candidate.key,
            reading.state,
            reading.raw_value,
            reading.detail,
            reading.error,
        )
    return (
        outcome.state,
        outcome.message,
        tuple(match.key for match in outcome.matches),
    )


def format_live_line(outcome: DetectionOutcome, detection_only: bool) -> str:
    timestamp = datetime.now().strftime("%H:%M:%S")
    candidate = outcome.candidate
    if candidate is not None:
        reading = outcome.reading or StatusReading()
        line = "[{}] راهبند پیدا شد | {} | وضعیت: {}".format(
            timestamp, candidate_short(candidate), state_label(reading.state)
        )
        if reading.raw_value is not None:
            line += " | خام: {}".format(reading.raw_value)
        if detection_only:
            line += " | فقط شناسایی"
        if reading.error:
            line += " | خطای خواندن: {}".format(reading.detail)
        return line
    return "[{}] راهبند پیدا نشد | {}".format(timestamp, outcome.message)


def setup_logger(log_path: Path) -> logging.Logger:
    logger = logging.getLogger("detect_barrier")
    logger.setLevel(logging.INFO)
    logger.propagate = False

    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        try:
            handler.close()
        except Exception:
            pass

    try:
        file_handler = logging.FileHandler(str(log_path), encoding="utf-8")
        file_handler.setFormatter(
            logging.Formatter("%(asctime)s | %(levelname)s | %(message)s", "%Y-%m-%d %H:%M:%S")
        )
        logger.addHandler(file_handler)
    except OSError as exc:
        print(
            "هشدار: فایل لاگ «{}» باز نشد ({}). برنامه بدون ثبت در فایل ادامه می‌دهد.".format(
                log_path, exc
            )
        )
        logger.addHandler(logging.NullHandler())

    return logger


# =============================================================================
# 9) خط فرمان، تشخیص یک‌باره و پایش زنده
# =============================================================================
def parse_hex_id(value: str) -> int:
    text = value.strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    if not text:
        raise argparse.ArgumentTypeError("شناسه VID/PID خالی است؛ مثال: 1a86")
    try:
        number = int(text, 16)
    except ValueError:
        raise argparse.ArgumentTypeError(
            "شناسه VID/PID باید هگز باشد؛ مثال: 1a86 یا 7523"
        )
    if not 0 <= number <= 0xFFFF:
        raise argparse.ArgumentTypeError("شناسه VID/PID باید بین 0000 و ffff باشد.")
    return number


def parse_int_auto(value: str) -> int:
    text = value.strip()
    if not text:
        raise ValueError("عدد خالی است.")
    try:
        if text.lower().startswith("0x"):
            return int(text, 16)
        return int(text, 10)
    except ValueError:
        raise ValueError("عدد نامعتبر: {}".format(value))


def parse_register(value: str) -> int:
    try:
        number = parse_int_auto(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc))
    if not 0 <= number <= 0xFFFF:
        raise argparse.ArgumentTypeError("آدرس رجیستر باید بین 0 و 65535 باشد.")
    return number


def parse_positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("عدد صحیح وارد کنید: {}".format(value))
    if number <= 0:
        raise argparse.ArgumentTypeError("عدد باید بزرگ‌تر از صفر باشد.")
    return number


def parse_positive_float(value: str) -> float:
    try:
        number = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("عدد وارد کنید: {}".format(value))
    if number <= 0:
        raise argparse.ArgumentTypeError("عدد باید بزرگ‌تر از صفر باشد.")
    return number


def non_empty_text(value: str) -> str:
    text = value.strip()
    if not text:
        raise argparse.ArgumentTypeError("مقدار نباید خالی باشد.")
    return text


def parse_status_map(value: str) -> Dict[int, str]:
    mapping: Dict[int, str] = {}
    if not value or not value.strip():
        return mapping

    for entry in value.split(","):
        item = entry.strip()
        if not item:
            continue
        if "=" not in item:
            raise ValueError(
                "هر مورد باید به شکل RAW=STATE باشد؛ مثال: 1=open,2=closed,0=moving"
            )
        raw_text, label_text = item.split("=", 1)
        raw_value = parse_int_auto(raw_text)
        if not 0 <= raw_value <= 0xFFFF:
            raise ValueError("مقدار خام «{}» باید بین 0 و 65535 باشد.".format(raw_text.strip()))

        normalized_label = " ".join(
            label_text.strip().replace("\u200c", " ").split()
        ).casefold()
        state = _STATE_ALIASES.get(normalized_label)
        if state is None:
            raise ValueError(
                "وضعیت «{}» شناخته نشد؛ مقادیر مجاز: open, closed, moving, unknown".format(
                    label_text.strip()
                )
            )
        if raw_value in mapping:
            raise ValueError("مقدار خام {} بیش از یک بار تعریف شده است.".format(raw_value))
        mapping[raw_value] = state

    return mapping


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "تشخیص راهبند پارکینگ روی USB و خواندن اختیاری وضعیت. "
            "به‌صورت پیش‌فرض فقط شناسایی انجام می‌شود و هیچ فرمان باز/بسته‌ای ارسال نمی‌شود."
        ),
        epilog=(
            "نمونه‌ها:\n"
            "  python detect_barrier.py --list\n"
            "  python detect_barrier.py\n"
            "  python detect_barrier.py --port COM3\n"
            "  python detect_barrier.py --vid 1a86 --pid 7523 --serial ABC123\n"
            "  python detect_barrier.py --port /dev/ttyUSB0 --watch --interval 3\n"
            "  python detect_barrier.py --port COM3 --protocol modbus-rtu --slave-id 1 "
            "--register 0 --status-map \"0=moving,1=open,2=closed\" --watch\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version", action="version", version="detect_barrier.py {}".format(VERSION)
    )
    parser.add_argument(
        "--list",
        dest="list_only",
        action="store_true",
        help="فقط همه دستگاه‌های USB و پورت‌های سریال را نشان بده و خارج شو.",
    )

    identification = parser.add_argument_group("شناسایی راهبند")
    identification.add_argument(
        "--vid",
        type=parse_hex_id,
        default=DEFAULT_VID,
        metavar="HEX",
        help="VID دستگاه به هگز؛ مثال: 1a86",
    )
    identification.add_argument(
        "--pid",
        type=parse_hex_id,
        default=DEFAULT_PID,
        metavar="HEX",
        help="PID دستگاه به هگز؛ مثال: 7523",
    )
    identification.add_argument(
        "--serial",
        type=non_empty_text,
        default=DEFAULT_SERIAL,
        metavar="TEXT",
        help="شماره سریال دقیق دستگاه راهبند.",
    )
    identification.add_argument(
        "--name",
        action="append",
        type=non_empty_text,
        default=None,
        metavar="TEXT",
        help="بخشی از نام محصول/سازنده/توضیح دستگاه (قابل تکرار).",
    )
    identification.add_argument(
        "--port",
        type=non_empty_text,
        default=DEFAULT_PORT,
        metavar="PORT",
        help="نام پورت سریال؛ مثال: COM3 یا /dev/ttyUSB0",
    )

    protocol = parser.add_argument_group("خواندن وضعیت (اختیاری و فقط‌خواندنی)")
    protocol.add_argument(
        "--protocol",
        choices=("none", "modbus-rtu"),
        default=DEFAULT_PROTOCOL,
        help="none = فقط شناسایی (پیش‌فرض) | modbus-rtu = خواندن رجیستر وضعیت",
    )
    protocol.add_argument(
        "--baudrate", type=parse_positive_int, default=DEFAULT_BAUDRATE, help="نرخ بادریت سریال."
    )
    protocol.add_argument(
        "--bytesize", type=int, choices=(7, 8), default=DEFAULT_BYTESIZE, help="تعداد بیت داده."
    )
    protocol.add_argument(
        "--parity", type=str.upper, choices=("N", "E", "O"), default=DEFAULT_PARITY, help="پریتی: N، E یا O"
    )
    protocol.add_argument(
        "--stopbits",
        type=float,
        choices=(1.0, 1.5, 2.0),
        default=DEFAULT_STOPBITS,
        help="بیت توقف: 1، 1.5 یا 2",
    )
    protocol.add_argument(
        "--timeout", type=parse_positive_float, default=DEFAULT_TIMEOUT, help="مهلت پاسخ سریال (ثانیه)."
    )
    protocol.add_argument(
        "--slave-id",
        type=int,
        default=DEFAULT_SLAVE_ID,
        metavar="N",
        help="آدرس Modbus دستگاه (1 تا 247).",
    )
    protocol.add_argument(
        "--modbus-function",
        type=int,
        choices=(3, 4),
        default=DEFAULT_MODBUS_FUNCTION,
        help="3 = Read Holding Registers | 4 = Read Input Registers (فقط خواندن).",
    )
    protocol.add_argument(
        "--register",
        type=parse_register,
        default=DEFAULT_REGISTER,
        metavar="ADDR",
        help="آدرس رجیستر وضعیت؛ مثال: 0x0000 یا 100",
    )
    protocol.add_argument(
        "--status-map",
        type=str,
        default=DEFAULT_STATUS_MAP,
        metavar="RAW=STATE,...",
        help="نقشه مقدار خام به وضعیت؛ مثال: \"0=moving,1=open,2=closed\"",
    )

    watching = parser.add_argument_group("پایش و لاگ")
    watching.add_argument(
        "--watch",
        action="store_true",
        help="بررسی مداوم؛ بعد از قطع شدن دستگاه، دوباره برای اتصال تلاش کن (خروج با Ctrl+C).",
    )
    watching.add_argument(
        "--interval",
        type=parse_positive_float,
        default=DEFAULT_INTERVAL,
        metavar="SEC",
        help="فاصله بررسی در حالت --watch (ثانیه).",
    )
    watching.add_argument(
        "--log-file",
        type=non_empty_text,
        default=None,
        metavar="PATH",
        help="مسیر فایل لاگ؛ پیش‌فرض: barrier.log در کنار برنامه.",
    )
    return parser


def criteria_from_args(args: argparse.Namespace) -> Criteria:
    return Criteria(
        vid=args.vid,
        pid=args.pid,
        serial=args.serial,
        port=args.port,
        name_keywords=args.name_keywords,
    )


def validate_and_prepare(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    if args.vid is not None and not 0 <= args.vid <= 0xFFFF:
        parser.error("--vid باید بین 0000 و ffff باشد.")
    if args.pid is not None and not 0 <= args.pid <= 0xFFFF:
        parser.error("--pid باید بین 0000 و ffff باشد.")
    if args.protocol not in ("none", "modbus-rtu"):
        parser.error("--protocol باید none یا modbus-rtu باشد.")
    if args.bytesize not in (7, 8):
        parser.error("--bytesize باید 7 یا 8 باشد.")
    if args.parity not in ("N", "E", "O"):
        parser.error("--parity باید N، E یا O باشد.")
    if args.stopbits not in (1.0, 1.5, 2.0):
        parser.error("--stopbits باید 1، 1.5 یا 2 باشد.")
    if not 1 <= args.slave_id <= 247:
        parser.error("--slave-id باید بین 1 و 247 باشد.")
    if args.modbus_function not in (3, 4):
        parser.error("--modbus-function باید 3 یا 4 باشد (فقط خواندن).")
    if args.register is not None and not 0 <= args.register <= 0xFFFF:
        parser.error("--register باید بین 0 و 65535 باشد.")

    if args.protocol == "modbus-rtu":
        if serial is None:
            parser.error(
                "برای --protocol modbus-rtu کتابخانه pyserial لازم است. اجرا کنید: pip install -r requirements.txt"
            )
        if args.register is None:
            parser.error(
                "برای --protocol modbus-rtu باید آدرس رجیستر وضعیت را با --register بدهید؛ "
                "مثلا --register 0x0000"
            )

    try:
        args.status_map_parsed = parse_status_map(args.status_map)
    except ValueError as exc:
        parser.error("--status-map نامعتبر است: {}".format(exc))

    if args.name:
        args.name_keywords = tuple(args.name)
    else:
        args.name_keywords = tuple(
            keyword.strip() for keyword in DEFAULT_NAME_KEYWORDS if keyword and keyword.strip()
        )

    interactive = sys.stdin.isatty()
    has_cli_criteria = (
        args.vid is not None
        or args.pid is not None
        or bool(args.serial)
        or bool(args.port)
        or bool(args.name_keywords)
    )
    if args.watch and not interactive and not has_cli_criteria:
        parser.error(
            "در حالت --watch غیرتعاملی باید حداقل یک معیار شناسایی بدهید: "
            "--port یا --vid/--pid یا --serial یا --name"
        )


def run_once(args: argparse.Namespace, criteria: Criteria, logger: logging.Logger) -> int:
    discovery = discover()
    print_inventory(discovery)
    log_discovery(discovery, logger)

    candidates = build_candidates(discovery)
    outcome = resolve_candidate(
        criteria,
        candidates,
        allow_prompt=sys.stdin.isatty(),
        discovery=discovery,
    )

    if outcome.candidate is not None:
        outcome.reading = read_barrier_status(outcome.candidate, args, logger)

    print_outcome(outcome)
    log_outcome(outcome, logger)

    if outcome.candidate is None:
        return 1
    if outcome.reading is not None and outcome.reading.error is not None:
        return 1
    return 0


def run_watch(args: argparse.Namespace, criteria: Criteria, logger: logging.Logger) -> int:
    discovery = discover()
    print_inventory(discovery)
    log_discovery(discovery, logger)

    candidates = build_candidates(discovery)
    outcome = resolve_candidate(
        criteria,
        candidates,
        allow_prompt=sys.stdin.isatty(),
        discovery=discovery,
    )

    pin: Optional[SelectionPin] = None
    if outcome.candidate is not None:
        if outcome.selected_by_user:
            pin = make_pin(outcome.candidate, candidates)
        outcome.reading = read_barrier_status(outcome.candidate, args, logger)
        print_outcome(outcome)
        log_outcome(outcome, logger)
    else:
        print_outcome(outcome)
        log_outcome(outcome, logger)
        if outcome.state in ("no_criteria", "ambiguous"):
            print(
                "پایش شروع نشد: دستگاه راهبند مشخص نشد. یک معیار دقیق بدهید یا برنامه را "
                "در ترمینال تعاملی اجرا کنید.",
            )
            return 1
        # دستگاه هنوز وصل نیست؛ پایش ادامه می‌یابد تا وصل شود.

    signature = outcome_signature(outcome)
    detection_only = args.protocol == "none"
    print()
    print(
        "پایش فعال شد: هر {:g} ثانیه بررسی می‌شود. برای خروج Ctrl+C بزنید.".format(
            args.interval
        )
    )

    try:
        while True:
            time.sleep(args.interval)
            try:
                discovery = discover()
                candidates = build_candidates(discovery)
                current = resolve_candidate(
                    criteria,
                    candidates,
                    allow_prompt=False,
                    discovery=discovery,
                    pin=pin,
                )
                if current.candidate is not None:
                    current.reading = read_barrier_status(
                        current.candidate, args, logger
                    )
            except Exception as exc:
                logger.exception("خطای پیش‌بینی‌نشده در چرخه پایش")
                timestamp = datetime.now().strftime("%H:%M:%S")
                print(
                    "[{}] خطا در بررسی دستگاه: {}: {} — چرخه بعد دوباره تلاش می‌شود.".format(
                        timestamp, type(exc).__name__, str(exc) or repr(exc)
                    )
                )
                signature = ("runtime_error", type(exc).__name__, str(exc))
                continue

            print(format_live_line(current, detection_only))
            current_signature = outcome_signature(current)
            if current_signature != signature:
                log_outcome(current, logger)
                signature = current_signature
    except KeyboardInterrupt:
        print()
        print("پایش متوقف شد.")
        logger.info("پایش با Ctrl+C متوقف شد.")
        return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    validate_and_prepare(parser, args)

    log_path = (
        Path(args.log_file).expanduser() if args.log_file else DEFAULT_LOG_FILE
    )
    logger = setup_logger(log_path)
    criteria = criteria_from_args(args)

    mode = "list" if args.list_only else ("watch" if args.watch else "detect")
    logger.info(
        "شروع برنامه | نسخه=%s | حالت=%s | معیارها=%s | پروتکل=%s | فایل لاگ=%s",
        VERSION,
        mode,
        criteria.describe(),
        args.protocol,
        log_path,
    )

    try:
        if args.list_only:
            discovery = discover()
            print_inventory(discovery)
            log_discovery(discovery, logger)
            return 0
        if args.watch:
            return run_watch(args, criteria, logger)
        return run_once(args, criteria, logger)
    except KeyboardInterrupt:
        print()
        print("عملیات با Ctrl+C متوقف شد.")
        logger.info("عملیات با Ctrl+C متوقف شد.")
        return 130
    except Exception as exc:
        logger.exception("خطای پیش‌بینی‌نشده")
        print(
            "خطای پیش‌بینی‌نشده: {}: {}. جزئیات در «{}» ثبت شد.".format(
                type(exc).__name__, str(exc) or repr(exc), log_path
            )
        )
        return 2


if __name__ == "__main__":
    sys.exit(main())
