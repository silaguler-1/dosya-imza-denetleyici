import os
import re
import sys
import json
import hashlib
from datetime import datetime, timezone

SIGNATURES = [
    ("PNG", b"\x89PNG\r\n\x1a\n", {".png"}),
    ("JPEG", b"\xff\xd8\xff", {".jpg", ".jpeg", ".jpe"}),
    ("GIF", b"GIF87a", {".gif"}),
    ("GIF", b"GIF89a", {".gif"}),
    ("PDF", b"%PDF-", {".pdf"}),
    ("ZIP", b"PK\x03\x04", {".zip", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".jar", ".apk"}),
    ("ZIP", b"PK\x05\x06", {".zip"}),
    ("ZIP", b"PK\x07\x08", {".zip"}),
    ("RAR", b"Rar!\x1a\x07\x00", {".rar"}),
    ("RAR", b"Rar!\x1a\x07\x01\x00", {".rar"}),
    ("7Z", b"7z\xbc\xaf\x27\x1c", {".7z"}),
    ("GZIP", b"\x1f\x8b", {".gz", ".tgz"}),
    ("BZIP2", b"BZh", {".bz2"}),
    ("XZ", b"\xfd7zXZ\x00", {".xz"}),
    ("ELF", b"\x7fELF", {"", ".elf", ".so", ".o", ".ko", ".bin"}),
    ("WINDOWS_EXECUTABLE", b"MZ", {".exe", ".dll", ".sys", ".scr"}),
    ("SQLITE", b"SQLite format 3\x00", {".db", ".sqlite", ".sqlite3"}),
    ("OLE_COMPOUND", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", {".doc", ".xls", ".ppt", ".msi"}),
    ("MP3", b"ID3", {".mp3"}),
    ("WAV_RIFF", b"RIFF", {".wav"}),
    ("WEBP_RIFF", b"RIFF", {".webp"}),
    ("AVI_RIFF", b"RIFF", {".avi"}),
]

TEXT_EXTENSIONS = {"", ".txt", ".py", ".sh", ".md", ".json", ".csv", ".log", ".conf", ".cfg", ".ini", ".xml", ".html", ".htm", ".css", ".js", ".c", ".h", ".yml", ".yaml"}

MEDIA_EXTENSIONS = {".mp4", ".m4v", ".mov", ".3gp"}

KNOWN_EXTENSIONS = TEXT_EXTENSIONS | MEDIA_EXTENSIONS
for signature_entry in SIGNATURES:
    KNOWN_EXTENSIONS = KNOWN_EXTENSIONS | signature_entry[2]

SEVERITY_ORDER = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}


def is_text(data):
    for byte in data:
        if byte < 32 and byte not in (9, 10, 12, 13):
            return False
    try:
        data.decode("utf-8")
    except UnicodeDecodeError as error:
        return len(data) == 4096 and error.start >= len(data) - 3
    return True


def detect_file_type(header):
    if header.startswith(b"RIFF") and len(header) >= 12:
        riff_kind = header[8:12]
        if riff_kind == b"WEBP":
            return "WEBP_RIFF", {".webp"}
        if riff_kind == b"WAVE":
            return "WAV_RIFF", {".wav"}
        if riff_kind == b"AVI ":
            return "AVI_RIFF", {".avi"}
    if len(header) >= 8 and header[4:8] == b"ftyp":
        return "ISO_BASE_MEDIA", MEDIA_EXTENSIONS
    if header.startswith(b"\xff\xfb") or header.startswith(b"\xff\xf3") or header.startswith(b"\xff\xf2"):
        return "MP3", {".mp3"}
    for file_type, signature, extensions in SIGNATURES:
        if header.startswith(signature):
            if file_type in {"WAV_RIFF", "WEBP_RIFF", "AVI_RIFF"}:
                continue
            if file_type == "ISO_BASE_MEDIA":
                continue
            if file_type == "WINDOWS_EXECUTABLE" and is_text(header):
                continue
            return file_type, extensions
    if is_text(header):
        return "TEXT", TEXT_EXTENSIONS
    return "UNKNOWN", set()


def is_mismatch(detected_type, extension, expected_extensions):
    return extension not in expected_extensions


def calculate_sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as file_handle:
        while True:
            chunk = file_handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def make_finding(code, message, severity, recommendation):
    return {
        "code": code,
        "message": message,
        "severity": severity,
        "öneri": recommendation
    }


def analyze_file(path, size_limit):
    extension = os.path.splitext(path)[1].lower()
    findings = []
    try:
        with open(path, "rb") as file_handle:
            header = file_handle.read(4096)
        file_size = os.path.getsize(path)
        sha256 = calculate_sha256(path)
        if file_size == 0:
            detected_type = "EMPTY"
            findings.append(make_finding(
                "EMPTY_FILE",
                "Dosya boş; dosya imzası tespit edilemedi.",
                "Medium",
                "Dosyanın kaynağını doğrulayın. Boş olması beklenmiyorsa dosyayı güvenilir kaynaktan yeniden alın."
            ))
        else:
            detected_type, expected_extensions = detect_file_type(header)
            if detected_type == "UNKNOWN":
                findings.append(make_finding(
                    "UNKNOWN_SIGNATURE",
                    "Dosyanın ilk baytları tanımlı imzalardan biriyle eşleşmedi.",
                    "Medium",
                    "Dosyayı açmadan önce kaynağını ve içeriğini güvenilir bir araçla doğrulayın; gerekirse imza veritabanını genişletin."
                ))
            elif is_mismatch(detected_type, extension, expected_extensions):
                findings.append(make_finding(
                    "EXTENSION_SIGNATURE_MISMATCH",
                    "Dosya uzantısı ile içerikten tespit edilen gerçek tür uyuşmuyor.",
                    "High",
                    "Dosyayı çalıştırmayın veya açmayın. Kaynağını doğrulayın, güvenlik taraması yapın ve yalnızca doğrulama sonrası doğru uzantıyı kullanın."
                ))
            else:
                findings.append(make_finding(
                    "SIGNATURE_EXTENSION_MATCH",
                    "Dosya imzası ile dosya uzantısı uyumlu.",
                    "Low",
                    "İmza ve uzantı eşleşiyor; bu sonuç dosyanın tamamen güvenli olduğunu kanıtlamaz. Gerektiğinde ek zararlı yazılım taraması yapın."
                ))
        if file_size > size_limit:
            findings.append(make_finding(
                "SIZE_LIMIT_EXCEEDED",
                "Dosya boyutu kişisel eşik değerini aşıyor: {} bayt.".format(size_limit),
                "Medium",
                "Dosyanın bu boyutta olmasının beklenip beklenmediğini kontrol edin."
            ))
        highest = max(findings, key=lambda item: SEVERITY_ORDER[item["severity"]])["severity"]
        return {
            "file": os.path.abspath(path),
            "file_name": os.path.basename(path),
            "extension": extension if extension else "(uzantısız)",
            "size_bytes": file_size,
            "detected_type": detected_type,
            "magic_number_hex": " ".join("{:02X}".format(byte) for byte in header[:16]),
            "sha256": sha256,
            "status": "suspicious" if highest in {"High", "Critical"} else ("review" if highest == "Medium" else "normal"),
            "severity": highest,
            "findings": findings
        }
    except (OSError, PermissionError) as error:
        findings.append(make_finding(
            "FILE_READ_ERROR",
            "Dosya okunamadı: " + str(error),
            "Medium",
            "Dosya yolunu ve okuma izinlerini kontrol edin; erişilemeyen dosya hakkında güvenlik kararı vermeyin."
        ))
        return {
            "file": os.path.abspath(path),
            "file_name": os.path.basename(path),
            "extension": extension if extension else "(uzantısız)",
            "detected_type": "UNREADABLE",
            "status": "error",
            "severity": "Medium",
            "findings": findings
        }


def collect_files(target):
    if os.path.isfile(target):
        return [target]
    if os.path.isdir(target):
        collected = []
        for root, directories, filenames in os.walk(target, followlinks=False):
            directories[:] = [name for name in directories if not os.path.islink(os.path.join(root, name))]
            for filename in filenames:
                full_path = os.path.join(root, filename)
                if not os.path.islink(full_path) and os.path.isfile(full_path):
                    collected.append(full_path)
        return sorted(collected)
    raise FileNotFoundError("Belirtilen dosya veya klasör bulunamadı: " + target)


def write_report(results, output_path, target, student_number, size_limit):
    counts = {"normal": 0, "review": 0, "suspicious": 0, "error": 0}
    severity_counts = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    for result in results:
        counts[result["status"]] += 1
        severity_counts[result["severity"]] += 1
    report = {
        "tool": "Dosya İmza/Uzantı Denetleyici",
        "version": "1.1",
        "student_number": student_number,
        "size_limit_bytes": size_limit,
        "scan_time_utc": datetime.now(timezone.utc).isoformat(),
        "target": os.path.abspath(target),
        "summary": {
            "total_files": len(results),
            "status_counts": counts,
            "severity_counts": severity_counts
        },
        "results": results
    }
    output_directory = os.path.dirname(os.path.abspath(output_path))
    os.makedirs(output_directory, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as report_file:
        json.dump(report, report_file, ensure_ascii=False, indent=4)
    return report


def main():
    if len(sys.argv) < 3 or len(sys.argv) > 4 or re.match(r"^[0-9]{2,}$", sys.argv[1]) is None:
        print("Kullanım: python3 dosya_imza_denetleyici.py <ogrenci_no> <dosya_veya_klasor> [rapor.json]")
        sys.exit(1)
    student_number = sys.argv[1]
    size_limit = (int(student_number[-2:]) + 1) * 1024
    target = sys.argv[2]
    output_path = sys.argv[3] if len(sys.argv) == 4 else "dosya_analiz_raporu.json"
    try:
        files = collect_files(target)
        if not files:
            print("Belirtilen klasörde incelenecek dosya bulunamadı.")
            sys.exit(2)
        results = [analyze_file(path, size_limit) for path in files]
        report = write_report(results, output_path, target, student_number, size_limit)
        print("Dosya analizi tamamlandı.")
        print("İncelenen dosya:", report["summary"]["total_files"])
        print("Normal:", report["summary"]["status_counts"]["normal"])
        print("Kontrol edilmeli:", report["summary"]["status_counts"]["review"])
        print("Şüpheli:", report["summary"]["status_counts"]["suspicious"])
        print("Okuma hatası:", report["summary"]["status_counts"]["error"])
        print("JSON raporu:", os.path.abspath(output_path))
    except (OSError, FileNotFoundError) as error:
        print("Hata:", str(error))
        sys.exit(2)


if __name__ == "__main__":
    main()
