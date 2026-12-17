"""Fase 11: móvil y escritorio estáticos, sin ejecutar binarios."""

from __future__ import annotations

import io
import json
import plistlib
import struct
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from optimus import aplicaciones
from optimus.aplicaciones import (ErrorAplicacion, analizar_escritorio,
                                  analizar_movil, informe_markdown)
from optimus.cli import main


def _zip_bytes(entradas: dict[str, bytes]) -> bytes:
    salida = io.BytesIO()
    with zipfile.ZipFile(salida, "w", zipfile.ZIP_DEFLATED) as z:
        for nombre, datos in entradas.items():
            z.writestr(nombre, datos)
    return salida.getvalue()


def _apk() -> bytes:
    manifiesto = b'''<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
 package="com.example.lab">
 <uses-permission android:name="android.permission.READ_SMS"/>
 <uses-permission android:name="android.permission.INTERNET"/>
 <application android:debuggable="true" android:allowBackup="true"
  android:usesCleartextTraffic="true"
  android:networkSecurityConfig="@xml/network_security_config">
  <activity android:name=".MainActivity" android:exported="true">
   <intent-filter><data android:scheme="optimuslab"
    android:host="abrir"/></intent-filter>
  </activity>
 </application>
</manifest>'''
    config = b'''<network-security-config><base-config
 cleartextTrafficPermitted="true"><trust-anchors>
 <certificates src="user"/></trust-anchors></base-config>
 </network-security-config>'''
    return _zip_bytes({
        "AndroidManifest.xml": manifiesto,
        "res/xml/network_security_config.xml": config,
        "classes.dex": b"dex\n035\x00 http://api.example.invalid/v1 "
                       b"api_key=secreto-laboratorio-123456",
        "lib/arm64-v8a/liblab.so": b"\x7fELF" + b"\x00" * 60,
        "META-INF/CERT.RSA": b"firma-sintetica",
    })


def _ipa() -> bytes:
    info = plistlib.dumps({
        "CFBundleIdentifier": "com.example.lab",
        "CFBundleShortVersionString": "1.0",
        "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
        "CFBundleURLTypes": [{"CFBundleURLSchemes": ["optimuslab"]}],
    })
    entitlements = plistlib.dumps({"get-task-allow": True})
    return _zip_bytes({
        "Payload/Lab.app/Info.plist": info,
        "Payload/Lab.app/Lab": b"\xcf\xfa\xed\xfe" + b"\x00" * 60
        + b" https://api.example.invalid token=secreto-ios-123456",
        "Payload/Lab.app/Frameworks/liblab.dylib": b"libreria",
        "Payload/Lab.app/Lab.entitlements": entitlements,
        "Payload/Lab.app/_CodeSignature/CodeResources": b"firma",
        "embedded.mobileprovision": b"perfil",
    })


def _pe() -> bytes:
    datos = bytearray(0x600)
    datos[:2] = b"MZ"
    struct.pack_into("<I", datos, 0x3C, 0x80)
    datos[0x80:0x84] = b"PE\x00\x00"
    coff = 0x84
    struct.pack_into("<HHIIIHH", datos, coff, 0x8664, 1, 123, 0, 0,
                     240, 0x2022)
    opcional = coff + 20
    struct.pack_into("<H", datos, opcional, 0x20B)
    struct.pack_into("<H", datos, opcional + 70, 0x0040)  # ASLR, sin DEP
    struct.pack_into("<I", datos, opcional + 108, 16)
    # Directorio imports RVA 0x1000; certificado ausente.
    struct.pack_into("<II", datos, opcional + 112 + 8, 0x1000, 40)
    seccion = opcional + 240
    datos[seccion:seccion + 5] = b".text"
    struct.pack_into("<IIII", datos, seccion + 8, 0x200, 0x1000,
                     0x200, 0x400)
    struct.pack_into("<I", datos, seccion + 36, 0xE0000020)  # R+W+X
    # Descriptor import en offset 0x400.
    struct.pack_into("<IIIII", datos, 0x400, 0x1040, 0, 0, 0x1060,
                     0x1040)
    struct.pack_into("<Q", datos, 0x440, 0x1080)
    datos[0x460:0x46D] = b"KERNEL32.dll\x00"
    struct.pack_into("<H", datos, 0x480, 0)
    datos[0x482:0x48C] = b"strcpy\x00\x00\x00\x00"
    datos[0x4A0:0x4D0] = (b"http://pe.example.invalid "
                          b"password=secreto-pe-123456")
    return bytes(datos)


def _elf() -> bytes:
    datos = bytearray(0x500)
    datos[:4] = b"\x7fELF"
    datos[4] = 2
    datos[5] = 1
    struct.pack_into("<HH", datos, 16, 3, 62)  # ET_DYN, x86_64
    struct.pack_into("<Q", datos, 32, 64)      # phoff
    struct.pack_into("<Q", datos, 40, 0x300)   # shoff
    struct.pack_into("<HHH", datos, 52, 64, 56, 2)
    struct.pack_into("<HHH", datos, 58, 64, 4, 3)
    # PT_GNU_STACK RW (NX), PT_GNU_RELRO sin BIND_NOW.
    struct.pack_into("<IIQQQQQQ", datos, 64, 0x6474E551, 6,
                     0, 0, 0, 0, 0, 0x10)
    struct.pack_into("<IIQQQQQQ", datos, 120, 0x6474E552, 4,
                     0, 0, 0, 0x10, 0x10, 0x10)
    # .dynsym en 0x200, .dynstr en 0x240, .shstrtab en 0x280.
    datos[0x240:0x240 + 27] = b"\x00strcpy\x00__stack_chk_fail\x00"
    struct.pack_into("<I", datos, 0x200, 1)
    struct.pack_into("<I", datos, 0x218, 8)
    datos[0x280:0x280 + 27] = b"\x00.dynsym\x00.dynstr\x00.shstrtab\x00"
    # Sección 0 nula; 1 dynsym; 2 shstrtab (link de dynsym apunta a 2
    # solo para la prueba sintética de nombres).
    struct.pack_into("<IIQQQQIIQQ", datos, 0x300 + 64,
                     1, 11, 2, 0, 0x200, 0x30, 2, 0, 8, 24)
    struct.pack_into("<IIQQQQIIQQ", datos, 0x300 + 128,
                     9, 3, 0, 0, 0x240, 0x1B, 0, 0, 1, 0)
    struct.pack_into("<IIQQQQIIQQ", datos, 0x300 + 192,
                     17, 3, 0, 0, 0x280, 0x1B, 0, 0, 1, 0)
    url = b"https://elf.example.invalid"
    datos[0x2C0:0x2C0 + len(url)] = url
    return bytes(datos)


def _macho() -> bytes:
    datos = bytearray(0x300)
    datos[:4] = b"\xcf\xfa\xed\xfe"
    struct.pack_into("<i", datos, 4, 0x0100000C)
    struct.pack_into("<I", datos, 16, 2)       # ncmds
    struct.pack_into("<I", datos, 20, 72 + 24)
    struct.pack_into("<I", datos, 24, 0x200000)  # PIE
    # LC_SEGMENT_64 __TEXT, initprot R+X, una sección.
    struct.pack_into("<II", datos, 32, 0x19, 72)
    datos[40:46] = b"__TEXT"
    struct.pack_into("<I", datos, 32 + 60, 5)
    struct.pack_into("<I", datos, 32 + 64, 0)
    # LC_CODE_SIGNATURE.
    struct.pack_into("<IIII", datos, 104, 0x1D, 16, 0x200, 16)
    datos[0x180:0x1C0] = b"___stack_chk_fail http://mac.example.invalid"
    return bytes(datos)


class Fase11MovilTests(unittest.TestCase):
    def _archivo(self, nombre: str, datos: bytes) -> Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        ruta = Path(tmp.name) / nombre
        ruta.write_bytes(datos)
        return ruta

    def test_apk_completo_y_secretos_redactados(self):
        resultado = analizar_movil(self._archivo("lab.apk", _apk()))
        android = resultado["android"]
        self.assertEqual(resultado["plataforma"], "android")
        self.assertEqual(android["paquete"], "com.example.lab")
        self.assertIn("android.permission.READ_SMS",
                      android["permisos_peligrosos"])
        self.assertTrue(android["debuggable"])
        self.assertTrue(android["allow_backup"])
        self.assertEqual(len(android["componentes_exportados"]), 1)
        self.assertIn("optimuslab://abrir", android["deep_links"])
        self.assertTrue(resultado["librerias_nativas"])
        self.assertTrue(android["firmas_presentes"])
        texto = json.dumps(resultado) + informe_markdown(resultado)
        self.assertNotIn("secreto-laboratorio-123456", texto)
        self.assertIn("<redactado>", texto)
        self.assertTrue(any(h["clase"] == "movil"
                            for h in resultado["hallazgos"]))

    def test_ipa_ats_entitlements_y_firma(self):
        resultado = analizar_movil(self._archivo("lab.ipa", _ipa()))
        ios = resultado["ios"]
        self.assertEqual(resultado["plataforma"], "ios")
        self.assertEqual(ios["bundle_id"], "com.example.lab")
        self.assertTrue(ios["ats"]["NSAllowsArbitraryLoads"])
        self.assertTrue(ios["entitlements"]["get_task_allow"])
        self.assertIn("optimuslab", ios["url_schemes"])
        self.assertTrue(ios["firma_codigo"])
        self.assertNotIn("secreto-ios-123456", json.dumps(resultado))

    def test_manifiesto_binario_sin_datos_honesto(self):
        datos = _zip_bytes({
            "AndroidManifest.xml": "android.permission.CAMERA".encode(
                "utf-16le"),
            "classes.dex": b"dex",
        })
        resultado = analizar_movil(self._archivo("binario.apk", datos))
        self.assertFalse(resultado["android"]["manifiesto_texto_legible"])
        self.assertEqual(resultado["android"]["debuggable"], "sin datos")
        self.assertIn("android.permission.CAMERA",
                      resultado["android"]["permisos"])

    def test_traversal_rechazado_sin_extraer(self):
        datos = _zip_bytes({"../fuera.txt": b"x"})
        with self.assertRaises(ErrorAplicacion):
            analizar_movil(self._archivo("malo.apk", datos))

    def test_zip_bomb_ratio_rechazado(self):
        datos = _zip_bytes({"grande.bin": b"\x00" * (11 * 1024 * 1024)})
        with self.assertRaises(ErrorAplicacion):
            analizar_movil(self._archivo("bomba.apk", datos))

    def test_limite_entradas(self):
        datos = _zip_bytes({f"a{i}.txt": b"x" for i in range(5)})
        with mock.patch.object(aplicaciones, "MAX_ENTRADAS_ZIP", 3):
            with self.assertRaises(ErrorAplicacion):
                analizar_movil(self._archivo("muchas.apk", datos))


class Fase11EscritorioTests(unittest.TestCase):
    def _archivo(self, nombre: str, datos: bytes) -> Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        ruta = Path(tmp.name) / nombre
        ruta.write_bytes(datos)
        return ruta

    def test_pe_imports_protecciones_y_wx(self):
        resultado = analizar_escritorio(self._archivo("lab.exe", _pe()))
        self.assertEqual(resultado["formato"], "pe")
        self.assertEqual(resultado["arquitectura"], "x86_64")
        self.assertTrue(resultado["protecciones"]["aslr_pie"])
        self.assertFalse(resultado["protecciones"]["dep_nx"])
        self.assertFalse(resultado["protecciones"]["firma_presente"])
        self.assertIn("strcpy", resultado["funciones_peligrosas"])
        self.assertTrue(any("W+X" in h["titulo"]
                            for h in resultado["hallazgos"]))
        self.assertNotIn("secreto-pe-123456", json.dumps(resultado))

    def test_elf_pie_nx_relro_canary(self):
        resultado = analizar_escritorio(self._archivo("lab", _elf()))
        self.assertEqual(resultado["formato"], "elf")
        self.assertTrue(resultado["protecciones"]["aslr_pie"])
        self.assertTrue(resultado["protecciones"]["dep_nx"])
        self.assertTrue(resultado["protecciones"]["canary"])
        self.assertEqual(resultado["protecciones"]["relro"], "parcial")
        self.assertIn("strcpy", resultado["funciones_peligrosas"])

    def test_macho_pie_firma_canary(self):
        resultado = analizar_escritorio(
            self._archivo("lab-macho", _macho()))
        self.assertEqual(resultado["formato"], "mach-o")
        self.assertEqual(resultado["arquitectura"], "arm64")
        self.assertTrue(resultado["protecciones"]["aslr_pie"])
        self.assertTrue(resultado["protecciones"]["firma_presente"])
        self.assertTrue(resultado["protecciones"]["canary"])

    def test_formato_desconocido_rechazado(self):
        with self.assertRaises(ErrorAplicacion):
            analizar_escritorio(self._archivo("lab.bin", b"hola"))


class Fase11CliTests(unittest.TestCase):
    def test_cli_bilingue_json_e_informe(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "lab.apk"
            apk.write_bytes(_apk())
            salida_json = Path(tmp) / "movil.json"
            salida_md = Path(tmp) / "movil.md"
            with redirect_stdout(io.StringIO()):
                codigo = main(["movil", "analizar", str(apk),
                               "--json", str(salida_json),
                               "--informe", str(salida_md)])
            self.assertEqual(codigo, 0)
            self.assertEqual(json.loads(
                salida_json.read_text())["plataforma"], "android")
            self.assertIn("Análisis estático autorizado",
                          salida_md.read_text())

            exe = Path(tmp) / "lab.exe"
            exe.write_bytes(_pe())
            with redirect_stdout(io.StringIO()) as salida:
                codigo = main(["--lang", "en", "desktop", "analyze",
                               str(exe)])
            self.assertEqual(codigo, 0)
            self.assertIn("escritorio", salida.getvalue())


if __name__ == "__main__":
    unittest.main()
