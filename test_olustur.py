import os
import sys

TEST_DIRECTORY = "ornek_test_dosyalari"


def main():
    if len(sys.argv) != 2 or not sys.argv[1].isdigit() or len(sys.argv[1]) < 2:
        print("Kullanım: python3 test_olustur.py <ogrenci_no>")
        sys.exit(1)
    size_limit = (int(sys.argv[1][-2:]) + 1) * 1024
    os.makedirs(TEST_DIRECTORY, exist_ok=True)
    samples = {
        "normal_png.png": bytes.fromhex("89504E470D0A1A0A") + b"KONTROLLU_PNG_IMZA_TESTI",
        "uzantisi_png_ama_mz.png": b"MZ\x90\x00" + b"KONTROLLU_UZANTI_UYUSMAZLIK_TESTI",
        "bilinmeyen.bin": b"\x00TANIMSIZ_IMZA_TESTI",
        "bos.txt": b"",
        "esik_ustu.txt": b"A" * (size_limit + 1)
    }
    for filename, content in samples.items():
        path = os.path.join(TEST_DIRECTORY, filename)
        with open(path, "wb") as sample_file:
            sample_file.write(content)
    print("Kontrollü test dosyaları oluşturuldu:", os.path.abspath(TEST_DIRECTORY))
    print("Bu dosyalar imza kontrolünü denemek için hazırlanmış örneklerdir; gerçek PNG veya çalıştırılabilir dosya değildir.")


if __name__ == "__main__":
    main()
