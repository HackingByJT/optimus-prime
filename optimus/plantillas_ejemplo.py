"""Plantillas ejemplo integradas del asistente de nuevo encargo.

Cuatro ejemplos listos para aplicar (Website, PC/máquina, WiFi y
Redes internas/AD): rellenan datos, descripción, meta y configuración
y generan un contrato JSON válido y editable. Los objetivos son
placeholders seguros (``.invalid`` o IP de laboratorio) y la ventana
se genera vigente por 30 días: el operador debe sustituir objetivo,
autorización y ventana por los reales de su encargo autorizado antes
de crear la corrida. Nada aquí autoriza tocar un tercero.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from .contrato import validar_contrato
from .estado import PlantillaEncargo

CLAVES_EJEMPLO = ("website", "pc", "wifi", "red-ad")

# nombre, categoria, descripcion, objetivo (meta), contrato_nombre,
# referencia y otorgada_por por idioma. La categoría coincide con los
# chips del asistente en cada idioma.
_TEXTOS = {
    "es": {
        "website": (
            "Ejemplo · Website", "Web",
            "Prueba web autorizada sobre el host exacto indicado en el "
            "contrato: cabeceras y TLS, rutas y formularios, inyección, "
            "XSS, autenticación, control de acceso y exposición de "
            "información, con evidencia redactada. Sustituye "
            "ejemplo.invalid por tu dominio autorizado y ajusta "
            "autorización y ventana antes de crear el encargo.",
            "Confirmar qué vulnerabilidades web son explotables dentro "
            "del alcance y entregar hallazgos con severidad, evidencia "
            "y corrección recomendada.",
            "Ejemplo website autorizado",
            "EJEMPLO: sustituir por la referencia de la autorización "
            "escrita del propietario del sitio",
            "EJEMPLO: nombre de quien autoriza"),
        "pc": (
            "Ejemplo · PC / máquina", "PC / máquina",
            "Auditoría autorizada de una PC o máquina concreta: "
            "servicios y puertos, versiones, configuración débil "
            "(SMB, SSH, RDP, WinRM) y rutas de escalada locales. "
            "Sustituye la IP de laboratorio por la de tu máquina "
            "autorizada y ajusta autorización y ventana.",
            "Saber qué servicios expone la máquina, cuáles son "
            "explotables y qué corregir primero.",
            "Ejemplo PC / máquina autorizada",
            "EJEMPLO: sustituir por la autorización del propietario "
            "de la máquina",
            "EJEMPLO: nombre de quien autoriza"),
        "wifi": (
            "Ejemplo · WiFi", "WiFi",
            "Auditoría WiFi autorizada de tu propia red: cifrado, "
            "configuración del punto de acceso y clientes, sin "
            "desautenticación ni ataques a redes ajenas. Sustituye el "
            "SSID y el BSSID de ejemplo por los de tu red y ajusta "
            "autorización y ventana.",
            "Confirmar que la red propia usa cifrado y configuración "
            "seguros y qué ajustes aplicar.",
            "Ejemplo WiFi propio autorizado",
            "EJEMPLO: sustituir por la autorización del propietario "
            "de la red WiFi",
            "EJEMPLO: nombre de quien autoriza"),
        "red-ad": (
            "Ejemplo · Redes internas / AD", "Red interna",
            "Prueba interna autorizada sobre el segmento y el "
            "controlador de dominio del contrato: inventario, "
            "SMB/LDAP/Kerberos, delegaciones, GPO y rutas a Domain "
            "Admins. Sustituye el segmento de laboratorio por el "
            "autorizado y ajusta autorización y ventana.",
            "Medir la exposición interna y AD, las rutas de escalada "
            "y las correcciones prioritarias.",
            "Ejemplo red interna / AD autorizada",
            "EJEMPLO: sustituir por la autorización escrita de la "
            "empresa propietaria de la red",
            "EJEMPLO: nombre de quien autoriza"),
    },
    "en": {
        "website": (
            "Example · Website", "Web",
            "Authorized web test on the exact host in the contract: "
            "headers and TLS, routes and forms, injection, XSS, "
            "authentication, access control and information exposure, "
            "with redacted evidence. Replace ejemplo.invalid with "
            "your authorized domain and adjust authorization and "
            "window before creating the engagement.",
            "Confirm which web vulnerabilities are exploitable within "
            "scope and deliver findings with severity, evidence and "
            "recommended fixes.",
            "Authorized website example",
            "EXAMPLE: replace with the site owner's written "
            "authorization reference",
            "EXAMPLE: name of who authorizes"),
        "pc": (
            "Example · PC / machine", "PC / machine",
            "Authorized audit of one PC or machine: services and "
            "ports, versions, weak configuration (SMB, SSH, RDP, "
            "WinRM) and local escalation paths. Replace the lab IP "
            "with your authorized machine and adjust authorization "
            "and window.",
            "Know which services the machine exposes, which are "
            "exploitable and what to fix first.",
            "Authorized PC / machine example",
            "EXAMPLE: replace with the machine owner's authorization",
            "EXAMPLE: name of who authorizes"),
        "wifi": (
            "Example · WiFi", "WiFi",
            "Authorized WiFi audit of your own network: encryption, "
            "access point and client configuration, without "
            "deauthentication or attacks on other networks. Replace "
            "the example SSID and BSSID with your network's and "
            "adjust authorization and window.",
            "Confirm your own network uses secure encryption and "
            "configuration and which settings to apply.",
            "Authorized own WiFi example",
            "EXAMPLE: replace with the WiFi network owner's "
            "authorization",
            "EXAMPLE: name of who authorizes"),
        "red-ad": (
            "Example · Internal network / AD", "Internal network",
            "Authorized internal test on the contract segment and "
            "domain controller: inventory, SMB/LDAP/Kerberos, "
            "delegations, GPO and paths to Domain Admins. Replace "
            "the lab segment with the authorized one and adjust "
            "authorization and window.",
            "Measure internal and AD exposure, escalation paths and "
            "priority fixes.",
            "Authorized internal network / AD example",
            "EXAMPLE: replace with the written authorization of the "
            "company owning the network",
            "EXAMPLE: name of who authorizes"),
    },
    "zh-CN": {
        "website": (
            "示例 · 网站", "Web",
            "对合同中确切主机进行授权 Web 测试：标头与 TLS、路由与表单、"
            "注入、XSS、身份验证、访问控制和信息暴露，证据已脱敏。"
            "创建任务前，请将 ejemplo.invalid 替换为你获授权的域名，"
            "并调整授权与时间窗口。",
            "确认范围内哪些 Web 漏洞可被利用，并交付包含严重程度、"
            "证据和修复建议的发现。",
            "授权网站示例",
            "示例：替换为站点所有者的书面授权编号",
            "示例：授权人姓名"),
        "pc": (
            "示例 · PC / 机器", "PC / 机器",
            "对一台 PC 或机器进行授权审计：服务与端口、版本、弱配置"
            "（SMB、SSH、RDP、WinRM）和本地提权路径。请将实验室 IP "
            "替换为你获授权的机器，并调整授权与时间窗口。",
            "了解该机器暴露了哪些服务、哪些可被利用，以及应先修复什么。",
            "授权 PC / 机器示例",
            "示例：替换为机器所有者的授权",
            "示例：授权人姓名"),
        "wifi": (
            "示例 · WiFi", "WiFi",
            "对你自己的网络进行授权 WiFi 审计：加密、接入点与客户端"
            "配置，不进行去认证，也不攻击其他网络。请将示例 SSID 和 "
            "BSSID 替换为你的网络，并调整授权与时间窗口。",
            "确认自己的网络使用安全的加密与配置，以及应应用哪些设置。",
            "授权自有 WiFi 示例",
            "示例：替换为 WiFi 网络所有者的授权",
            "示例：授权人姓名"),
        "red-ad": (
            "示例 · 内网 / AD", "内网",
            "对合同网段和域控制器进行授权内网测试：资产清单、"
            "SMB/LDAP/Kerberos、委派、GPO 以及通往 Domain Admins 的"
            "路径。请将实验室网段替换为获授权网段，并调整授权与"
            "时间窗口。",
            "衡量内网与 AD 的暴露面、提权路径和优先修复项。",
            "授权内网 / AD 示例",
            "示例：替换为拥有该网络的公司的书面授权",
            "示例：授权人姓名"),
    },
    "pt-BR": {
        "website": (
            "Exemplo · Website", "Web",
            "Teste web autorizado no host exato do contrato: "
            "cabeçalhos e TLS, rotas e formulários, injeção, XSS, "
            "autenticação, controle de acesso e exposição de "
            "informação, com evidência redigida. Substitua "
            "ejemplo.invalid pelo seu domínio autorizado e ajuste "
            "autorização e janela antes de criar o encargo.",
            "Confirmar quais vulnerabilidades web são exploráveis "
            "dentro do escopo e entregar achados com severidade, "
            "evidência e correção recomendada.",
            "Exemplo de website autorizado",
            "EXEMPLO: substituir pela referência da autorização "
            "escrita do proprietário do site",
            "EXEMPLO: nome de quem autoriza"),
        "pc": (
            "Exemplo · PC / máquina", "PC / máquina",
            "Auditoria autorizada de um PC ou máquina: serviços e "
            "portas, versões, configuração fraca (SMB, SSH, RDP, "
            "WinRM) e rotas locais de escalação. Substitua o IP de "
            "laboratório pela sua máquina autorizada e ajuste "
            "autorização e janela.",
            "Saber quais serviços a máquina expõe, quais são "
            "exploráveis e o que corrigir primeiro.",
            "Exemplo de PC / máquina autorizado",
            "EXEMPLO: substituir pela autorização do proprietário "
            "da máquina",
            "EXEMPLO: nome de quem autoriza"),
        "wifi": (
            "Exemplo · WiFi", "WiFi",
            "Auditoria WiFi autorizada da sua própria rede: "
            "criptografia, configuração do ponto de acesso e dos "
            "clientes, sem desautenticação nem ataques a outras "
            "redes. Substitua o SSID e o BSSID de exemplo pelos da "
            "sua rede e ajuste autorização e janela.",
            "Confirmar que a sua rede usa criptografia e "
            "configuração seguras e quais ajustes aplicar.",
            "Exemplo de WiFi próprio autorizado",
            "EXEMPLO: substituir pela autorização do proprietário "
            "da rede WiFi",
            "EXEMPLO: nome de quem autoriza"),
        "red-ad": (
            "Exemplo · Rede interna / AD", "Rede interna",
            "Teste interno autorizado no segmento e no controlador "
            "de domínio do contrato: inventário, SMB/LDAP/Kerberos, "
            "delegações, GPO e rotas até Domain Admins. Substitua o "
            "segmento de laboratório pelo autorizado e ajuste "
            "autorização e janela.",
            "Medir a exposição interna e do AD, as rotas de "
            "escalação e as correções prioritárias.",
            "Exemplo de rede interna / AD autorizado",
            "EXEMPLO: substituir pela autorização escrita da "
            "empresa proprietária da rede",
            "EXEMPLO: nome de quem autoriza"),
    },
    "fr": {
        "website": (
            "Exemple · Site web", "Web",
            "Test web autorisé sur l'hôte exact du contrat : "
            "en-têtes et TLS, routes et formulaires, injection, XSS, "
            "authentification, contrôle d'accès et exposition "
            "d'informations, avec preuves expurgées. Remplacez "
            "ejemplo.invalid par votre domaine autorisé et ajustez "
            "l'autorisation et la fenêtre avant de créer la mission.",
            "Confirmer quelles vulnérabilités web sont exploitables "
            "dans le périmètre et livrer des constats avec gravité, "
            "preuves et corrections recommandées.",
            "Exemple de site web autorisé",
            "EXEMPLE : remplacer par la référence de l'autorisation "
            "écrite du propriétaire du site",
            "EXEMPLE : nom de la personne qui autorise"),
        "pc": (
            "Exemple · PC / machine", "PC / machine",
            "Audit autorisé d'un PC ou d'une machine : services et "
            "ports, versions, configuration faible (SMB, SSH, RDP, "
            "WinRM) et chemins d'escalade locaux. Remplacez l'IP de "
            "laboratoire par votre machine autorisée et ajustez "
            "l'autorisation et la fenêtre.",
            "Savoir quels services la machine expose, lesquels sont "
            "exploitables et quoi corriger en premier.",
            "Exemple de PC / machine autorisé",
            "EXEMPLE : remplacer par l'autorisation du propriétaire "
            "de la machine",
            "EXEMPLE : nom de la personne qui autorise"),
        "wifi": (
            "Exemple · WiFi", "WiFi",
            "Audit WiFi autorisé de votre propre réseau : chiffrement, "
            "configuration du point d'accès et des clients, sans "
            "désauthentification ni attaques contre d'autres réseaux. "
            "Remplacez le SSID et le BSSID d'exemple par ceux de "
            "votre réseau et ajustez l'autorisation et la fenêtre.",
            "Confirmer que votre réseau utilise un chiffrement et "
            "une configuration sûrs et quels réglages appliquer.",
            "Exemple de WiFi personnel autorisé",
            "EXEMPLE : remplacer par l'autorisation du propriétaire "
            "du réseau WiFi",
            "EXEMPLE : nom de la personne qui autorise"),
        "red-ad": (
            "Exemple · Réseau interne / AD", "Réseau interne",
            "Test interne autorisé sur le segment et le contrôleur "
            "de domaine du contrat : inventaire, SMB/LDAP/Kerberos, "
            "délégations, GPO et chemins vers Domain Admins. "
            "Remplacez le segment de laboratoire par celui autorisé "
            "et ajustez l'autorisation et la fenêtre.",
            "Mesurer l'exposition interne et AD, les chemins "
            "d'escalade et les corrections prioritaires.",
            "Exemple de réseau interne / AD autorisé",
            "EXEMPLE : remplacer par l'autorisation écrite de "
            "l'entreprise propriétaire du réseau",
            "EXEMPLE : nom de la personne qui autorise"),
    },
    "de": {
        "website": (
            "Beispiel · Website", "Web",
            "Autorisierter Webtest auf dem genauen Host im Vertrag: "
            "Header und TLS, Routen und Formulare, Injection, XSS, "
            "Authentifizierung, Zugriffskontrolle und "
            "Informationsoffenlegung, mit geschwärzten Belegen. "
            "Ersetze ejemplo.invalid durch deine autorisierte "
            "Domain und passe Autorisierung und Zeitfenster an, "
            "bevor du den Auftrag erstellst.",
            "Bestätigen, welche Web-Schwachstellen im Umfang "
            "ausnutzbar sind, und Befunde mit Schweregrad, Belegen "
            "und empfohlenen Korrekturen liefern.",
            "Beispiel autorisierte Website",
            "BEISPIEL: durch die schriftliche Autorisierungsreferenz "
            "des Site-Eigentümers ersetzen",
            "BEISPIEL: Name der autorisierenden Person"),
        "pc": (
            "Beispiel · PC / Maschine", "PC / Maschine",
            "Autorisiertes Audit eines PCs oder einer Maschine: "
            "Dienste und Ports, Versionen, schwache Konfiguration "
            "(SMB, SSH, RDP, WinRM) und lokale Eskalationswege. "
            "Ersetze die Labor-IP durch deine autorisierte Maschine "
            "und passe Autorisierung und Zeitfenster an.",
            "Wissen, welche Dienste die Maschine exponiert, welche "
            "ausnutzbar sind und was zuerst zu korrigieren ist.",
            "Beispiel autorisierter PC / Maschine",
            "BEISPIEL: durch die Autorisierung des "
            "Maschineneigentümers ersetzen",
            "BEISPIEL: Name der autorisierenden Person"),
        "wifi": (
            "Beispiel · WiFi", "WiFi",
            "Autorisiertes WiFi-Audit deines eigenen Netzwerks: "
            "Verschlüsselung, Konfiguration von Access Point und "
            "Clients, ohne Deauthentifizierung oder Angriffe auf "
            "fremde Netzwerke. Ersetze Beispiel-SSID und -BSSID "
            "durch die deines Netzwerks und passe Autorisierung und "
            "Zeitfenster an.",
            "Bestätigen, dass dein Netzwerk sichere Verschlüsselung "
            "und Konfiguration nutzt und welche Einstellungen "
            "anzuwenden sind.",
            "Beispiel autorisiertes eigenes WiFi",
            "BEISPIEL: durch die Autorisierung des "
            "WiFi-Netzwerkeigentümers ersetzen",
            "BEISPIEL: Name der autorisierenden Person"),
        "red-ad": (
            "Beispiel · Internes Netz / AD", "Internes Netz",
            "Autorisierter interner Test auf Segment und "
            "Domänencontroller des Vertrags: Inventar, "
            "SMB/LDAP/Kerberos, Delegierungen, GPO und Wege zu "
            "Domain Admins. Ersetze das Laborsegment durch das "
            "autorisierte und passe Autorisierung und Zeitfenster an.",
            "Interne und AD-Exposition, Eskalationswege und "
            "prioritäre Korrekturen messen.",
            "Beispiel autorisiertes internes Netz / AD",
            "BEISPIEL: durch die schriftliche Autorisierung des "
            "netzwerkeigentümers Unternehmens ersetzen",
            "BEISPIEL: Name der autorisierenden Person"),
    },
}

# Objetivos, acciones, ritmo y configuración por ejemplo. Los valores
# son placeholders seguros: .invalid no resuelve y las IP son de
# laboratorio; el BSSID es localmente administrado (02:...).
_DEFINICIONES = {
    "website": {
        "objetivos": [{"tipo": "dominio", "valor": "ejemplo.invalid",
                       "puertos": [80, 443]}],
        "permitidas": ["reconocimiento", "explotacion", "reporte"],
        "prohibidas": ["dos", "fuerza_bruta", "exfiltracion",
                       "destruccion_datos", "post_explotacion",
                       "salir_del_alcance"],
        "ritmo": 2, "presupuesto": 0.50, "concurrencia": 2,
        "iteraciones": 3, "tiempo": 60, "modo": "equilibrado",
        "cobertura": 100,
    },
    "pc": {
        "objetivos": [{"tipo": "ip", "valor": "10.77.20.10",
                       "puertos": [22, 80, 135, 139, 445, 3389,
                                   5985, 5986]}],
        "permitidas": ["reconocimiento", "explotacion", "reporte"],
        "prohibidas": ["dos", "fuerza_bruta", "exfiltracion",
                       "destruccion_datos", "persistencia",
                       "salir_del_alcance"],
        "ritmo": 2, "presupuesto": 0.50, "concurrencia": 1,
        "iteraciones": 2, "tiempo": 60, "modo": "equilibrado",
        "cobertura": 100,
    },
    "wifi": {
        "objetivos": [{"tipo": "wifi", "valor": "RED-EJEMPLO.invalid",
                       "bssid": "02:00:00:00:00:01"}],
        "permitidas": ["reconocimiento", "reporte"],
        "prohibidas": ["dos", "desautenticacion", "fuerza_bruta",
                       "exfiltracion", "destruccion_datos",
                       "salir_del_alcance"],
        "ritmo": 1, "presupuesto": 0.25, "concurrencia": 1,
        "iteraciones": 2, "tiempo": 45, "modo": "equilibrado",
        "cobertura": 100,
    },
    "red-ad": {
        "objetivos": [
            {"tipo": "cidr", "valor": "10.77.10.0/28",
             "puertos": [53, 88, 135, 139, 389, 445, 636, 3389,
                         5985, 5986]},
            {"tipo": "ip", "valor": "10.77.10.10",
             "puertos": [53, 88, 135, 139, 389, 445, 464, 636,
                         3268, 3269]},
            {"tipo": "dominio", "valor": "lab.optimus.invalid"},
        ],
        "permitidas": ["reconocimiento", "explotacion",
                       "post_explotacion", "reporte"],
        "prohibidas": ["dos", "fuerza_bruta", "exfiltracion",
                       "destruccion_datos", "persistencia",
                       "salir_del_alcance"],
        "ritmo": 5, "presupuesto": 1.00, "concurrencia": 2,
        "iteraciones": 3, "tiempo": 120, "modo": "cobertura",
        "cobertura": 100,
    },
}


def plantilla_ejemplo(clave: str, lang: str = "es",
                      ahora: datetime | None = None) -> PlantillaEncargo:
    """Ejemplo listo para aplicar; contrato válido y editable.

    La ventana nace vigente (hoy → +30 días, UTC) para que el
    asistente lo reconozca; sigue siendo editable en el JSON.
    """
    if clave not in _DEFINICIONES:
        raise KeyError(f"plantilla ejemplo no existe: {clave}")
    textos = _TEXTOS.get(lang) or _TEXTOS["es"]
    (nombre, categoria, descripcion, objetivo, contrato_nombre,
     referencia, otorgada) = textos[clave]
    definicion = _DEFINICIONES[clave]
    ahora = ahora or datetime.now(timezone.utc)
    inicio = ahora.replace(hour=0, minute=0, second=0, microsecond=0)
    fin = inicio + timedelta(days=30, hours=23, minutes=59,
                             seconds=59)
    contrato = {
        "nombre": contrato_nombre,
        "autorizacion": {
            "referencia": referencia,
            "otorgada_por": otorgada,
            "fecha": inicio.date().isoformat(),
        },
        "objetivos": [dict(o) for o in definicion["objetivos"]],
        "ventana": {"inicio": inicio.isoformat(),
                    "fin": fin.isoformat()},
        "acciones_permitidas": list(definicion["permitidas"]),
        "acciones_prohibidas": list(definicion["prohibidas"]),
        "limites": {
            "max_peticiones_por_segundo": definicion["ritmo"]},
    }
    validar_contrato(contrato)  # el ejemplo siempre debe ser válido
    return PlantillaEncargo(
        id=0, empresa_id=0, nombre=nombre, descripcion=descripcion,
        contrato=contrato,
        presupuesto_usd=definicion["presupuesto"],
        concurrencia=definicion["concurrencia"],
        iteraciones=definicion["iteraciones"], modelo="eco",
        creado="", actualizado="",
        configuracion={
            "nombre_encargo": nombre,
            "categoria": categoria,
            "objetivo": objetivo,
            "tiempo_limite_min": definicion["tiempo"],
            "modo": definicion["modo"],
            "cobertura_activos": definicion["cobertura"],
            "concurrencia": definicion["concurrencia"],
            "iteraciones": definicion["iteraciones"],
            "modelo": "eco",
            "cuentas_prueba": [],
            "ejemplo": clave,
        })


def plantillas_ejemplo(lang: str = "es",
                       ahora: datetime | None = None) -> list:
    return [plantilla_ejemplo(clave, lang, ahora)
            for clave in CLAVES_EJEMPLO]
