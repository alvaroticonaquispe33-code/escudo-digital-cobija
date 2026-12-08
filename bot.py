import asyncio
import base64
import hashlib
import os
import re
import sqlite3
import time
from io import BytesIO

import cv2
import numpy as np
import requests
from aiogram import Bot, Dispatcher, F
from aiogram.client.session.aiohttp import AiohttpSession
from aiogram.filters import Command
from aiogram.types import Message
from dotenv import load_dotenv

load_dotenv()

BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
VT_API_KEY = os.getenv("VT_API_KEY", "").strip()

if not BOT_TOKEN:
    raise ValueError("Falta BOT_TOKEN en el archivo .env o variables de entorno.")


def obtener_proxy() -> str | None:
    proxy = (os.getenv("HTTPS_PROXY") or os.getenv("HTTP_PROXY") or "").strip()
    if proxy:
        return proxy
    # En PythonAnywhere el servidor suele estar en /home/<usuario> o tener PYTHONANYWHERE_DOMAIN
    if os.getenv("PYTHONANYWHERE_DOMAIN") or os.path.exists("/var/log/pythonanywhere.error.log"):
        return "http://proxy.server:3128"
    return None


PROXY_URL = obtener_proxy()
REQUESTS_PROXIES = {"http": PROXY_URL, "https": PROXY_URL} if PROXY_URL else None

DB_PATH = "cache_seguridad.db"
VT_HEADERS = {"x-apikey": VT_API_KEY} if VT_API_KEY else {}

session = AiohttpSession(proxy=PROXY_URL) if PROXY_URL else AiohttpSession()
bot = Bot(token=BOT_TOKEN, session=session)
dp = Dispatcher()


def init_db():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS consultas_cache (
            clave TEXT PRIMARY KEY,
            tipo TEXT,
            resumen TEXT,
            actualizado_en INTEGER
        )
        """
    )
    conn.commit()
    conn.close()


def obtener_cache(clave: str, max_edad_segundos: int = 86400):
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(
        "SELECT resumen, actualizado_en FROM consultas_cache WHERE clave = ?",
        (clave,),
    )
    fila = cur.fetchone()
    conn.close()
    if not fila:
        return None
    resumen, ts = fila
    if (time.time() - ts) > max_edad_segundos:
        return None
    return resumen


def guardar_cache(clave: str, tipo: str, resumen: str):
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(
        """
        INSERT OR REPLACE INTO consultas_cache (clave, tipo, resumen, actualizado_en)
        VALUES (?, ?, ?, ?)
        """,
        (clave, tipo, resumen, int(time.time())),
    )
    conn.commit()
    conn.close()


def extraer_urls(texto: str) -> list[str]:
    patron = r"https?://[^\s<>\"']+"
    return re.findall(patron, texto or "", flags=re.IGNORECASE)


def consultar_virustotal_hash(sha256_hash: str) -> str:
    clave_cache = f"hash:{sha256_hash}"
    en_cache = obtener_cache(clave_cache)
    if en_cache:
        return f"{en_cache}\n_(Respuesta desde caché local)_"

    if not VT_API_KEY:
        return (
            f"SHA-256: `{sha256_hash}`\n"
            "⚠️ No configuraste `VT_API_KEY` todavía para consultar VirusTotal."
        )

    url = f"https://www.virustotal.com/api/v3/files/{sha256_hash}"
    try:
        resp = requests.get(
            url, headers=VT_HEADERS, proxies=REQUESTS_PROXIES, timeout=20
        )
        if resp.status_code == 200:
            data = resp.json().get("data", {}).get("attributes", {})
            stats = data.get("last_analysis_stats", {})
            maliciosos = stats.get("malicious", 0)
            sospechosos = stats.get("suspicious", 0)
            nombre = data.get("meaningful_name") or "Sin nombre registrado"

            if maliciosos > 0 or sospechosos > 0:
                estado = "🔴 ALERTA: Detecciones de riesgo en el archivo"
            else:
                estado = "🟢 Sin detecciones maliciosas registradas en VirusTotal"

            resumen = (
                f"{estado}\n"
                f"• Nombre registrado: `{nombre}`\n"
                f"• Maliciosos: *{maliciosos}* | Sospechosos: *{sospechosos}*\n"
                f"• SHA-256: `{sha256_hash[:24]}...`"
            )
            guardar_cache(clave_cache, "archivo", resumen)
            return resumen

        if resp.status_code == 404:
            return (
                "🟡 Archivo sin historial previo en VirusTotal.\n"
                f"• SHA-256: `{sha256_hash[:24]}...`\n"
                "• Precaución: no abras ni instales archivos (.apk, .exe, etc.) de origen dudoso."
            )

        if resp.status_code == 429:
            return "⏳ Límite gratuito por minuto de VirusTotal alcanzado. Espera 1 minuto e intenta de nuevo."

        return f"⚠️ No se pudo consultar VirusTotal (código {resp.status_code})."
    except requests.RequestException:
        return "⚠️ Error de conexión al consultar VirusTotal (posible restricción de red o proxy)."


def consultar_virustotal_url(enlace: str) -> str:
    url_hash = hashlib.sha256(enlace.encode("utf-8")).hexdigest()
    clave_cache = f"url:{url_hash}"
    en_cache = obtener_cache(clave_cache)
    if en_cache:
        return f"{en_cache}\n_(Respuesta desde caché local)_"

    if not VT_API_KEY:
        return (
            f"Enlace detectado: `{enlace}`\n"
            "⚠️ Configura `VT_API_KEY` en `.env` para analizarlo en VirusTotal."
        )

    vt_url_id = re.sub(r"=+$", "", base64.urlsafe_b64encode(enlace.encode()).decode())
    endpoint = f"https://www.virustotal.com/api/v3/urls/{vt_url_id}"
    try:
        resp = requests.get(
            endpoint, headers=VT_HEADERS, proxies=REQUESTS_PROXIES, timeout=20
        )
        if resp.status_code == 200:
            stats = (
                resp.json()
                .get("data", {})
                .get("attributes", {})
                .get("last_analysis_stats", {})
            )
            maliciosos = stats.get("malicious", 0)
            sospechosos = stats.get("suspicious", 0)
            if maliciosos > 0 or sospechosos > 0:
                estado = "🔴 PELIGRO: Enlace marcado como malicioso o sospechoso"
            else:
                estado = "🟢 Sin reportes maliciosos en VirusTotal"

            resumen = (
                f"{estado}\n"
                f"• Enlace: `{enlace}`\n"
                f"• Maliciosos: *{maliciosos}* | Sospechosos: *{sospechosos}*"
            )
            guardar_cache(clave_cache, "url", resumen)
            return resumen

        if resp.status_code == 404:
            scan_resp = requests.post(
                "https://www.virustotal.com/api/v3/urls",
                headers=VT_HEADERS,
                data={"url": enlace},
                proxies=REQUESTS_PROXIES,
                timeout=20,
            )
            if scan_resp.status_code in (200, 201):
                return (
                    "🟡 Enlace nuevo enviado a análisis en VirusTotal.\n"
                    f"• Enlace: `{enlace}`\n"
                    "• Vuelve a consultarlo en ~1 minuto para ver el resultado."
                )
            return "🟡 Enlace sin historial en VirusTotal. Revísalo con cautela."

        if resp.status_code == 429:
            return "⏳ Límite gratuito por minuto de VirusTotal alcanzado. Espera 1 minuto."

        return f"⚠️ Error al revisar el enlace en VirusTotal (código {resp.status_code})."
    except requests.RequestException:
        return "⚠️ Error de red al consultar VirusTotal (posible restricción de red o proxy)."


def leer_qr_desde_bytes(img_bytes: bytes) -> list[str]:
    arr = np.frombuffer(img_bytes, np.uint8)
    imagen = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if imagen is None:
        return []

    detector = cv2.QRCodeDetector()
    resultados = []

    data, points, _ = detector.detectAndDecode(imagen)
    if points is not None and data:
        resultados.append(data.strip())

    if not resultados and hasattr(detector, "detectAndDecodeMulti"):
        ok, decoded_info, points_multi, _ = detector.detectAndDecodeMulti(imagen)
        if ok and points_multi is not None and decoded_info:
            for item in decoded_info:
                if item and item.strip() and item.strip() not in resultados:
                    resultados.append(item.strip())

    return resultados


@dp.message(Command("start"))
async def cmd_start(message: Message):
    await message.answer(
        "🛡️ *Escudo Digital Cobija*\n\n"
        "Envíame aquí *antes* de abrir o pagar:\n"
        "1️⃣ *Foto de un código QR* (leo su contenido sin abrirlo).\n"
        "2️⃣ *Mensaje o enlace sospechoso* (reviso las URLs).\n"
        "3️⃣ *Archivo (PDF, APK, etc.)* (verifico su hash en VirusTotal).\n\n"
        "⚠️ *Alerta:* Desconfía de mensajes urgentes, premios o avisos emergentes "
        "que piden 'actualizar' tu app o sistema desde enlaces o ventanas superpuestas.\n"
        "🔒 *No envíes* contraseñas, PINes, fotos de cédula ni datos sensibles.",
        parse_mode="Markdown",
    )


@dp.message(Command("ayuda"))
async def cmd_ayuda(message: Message):
    await cmd_start(message)


@dp.message(F.photo)
async def manejar_foto(message: Message):
    aviso = await message.answer("🔍 Leyendo código QR sin abrir enlaces...")
    foto = message.photo[-1]
    archivo = await bot.get_file(foto.file_id)
    buffer = BytesIO()
    await bot.download_file(archivo.file_path, destination=buffer)
    contenidos = leer_qr_desde_bytes(buffer.getvalue())

    if not contenidos:
        await aviso.edit_text(
            "⚠️ No pude detectar un código QR claro en la imagen. "
            "Prueba con una foto más nítida y centrada."
        )
        return

    lineas = ["📷 *QR decodificado (sin abrir):*"]
    for idx, texto_qr in enumerate(contenidos, start=1):
        lineas.append(f"\n*QR #{idx}:* `{texto_qr}`")
        urls = extraer_urls(texto_qr)
        for u in urls:
            res_vt = await asyncio.to_thread(consultar_virustotal_url, u)
            lineas.append(res_vt)
        if not urls:
            lineas.append("• El contenido no es una URL web.")

    lineas.append(
        "\n💡 Verifica siempre la identidad de quien envía el QR y nunca ingreses "
        "claves desde ventanas emergentes sospechosas."
    )
    await aviso.edit_text("\n".join(lineas), parse_mode="Markdown")


@dp.message(F.document)
async def manejar_documento(message: Message):
    doc = message.document
    nombre = doc.file_name or "archivo_sin_nombre"
    aviso = await message.answer(f"📄 Analizando `{nombre}`...", parse_mode="Markdown")

    archivo = await bot.get_file(doc.file_id)
    buffer = BytesIO()
    await bot.download_file(archivo.file_path, destination=buffer)
    sha256_hash = hashlib.sha256(buffer.getvalue()).hexdigest()

    alerta_doble_ext = ""
    if re.search(r"\.(pdf|doc|docx|xls|xlsx|jpg|png)\.(apk|exe|bat|scr|msi)$", nombre, re.I):
        alerta_doble_ext = "🚨 *Doble extensión detectada:* posible instalador/ejecutable disfrazado.\n"

    reporte = await asyncio.to_thread(consultar_virustotal_hash, sha256_hash)
    await aviso.edit_text(
        f"📁 *Archivo:* `{nombre}` ({doc.file_size or 0} bytes)\n"
        f"{alerta_doble_ext}\n{reporte}",
        parse_mode="Markdown",
    )


@dp.message(F.text)
async def manejar_texto(message: Message):
    urls = extraer_urls(message.text or "")
    if not urls:
        await message.answer(
            "Envíame un *enlace (`http...`)*, una *foto con código QR* o un *archivo* "
            "para analizarlo.",
            parse_mode="Markdown",
        )
        return

    aviso = await message.answer(f"🔗 Analizando {len(urls)} enlace(s)...")
    resultados = await asyncio.gather(
        *(asyncio.to_thread(consultar_virustotal_url, u) for u in urls[:3])
    )
    await aviso.edit_text("\n\n".join(resultados), parse_mode="Markdown")


async def main():
    init_db()
    print(f"Bot en ejecución... (Proxy: {PROXY_URL or 'ninguno'})")
    await dp.start_polling(bot)


if __name__ == "__main__":
    asyncio.run(main())