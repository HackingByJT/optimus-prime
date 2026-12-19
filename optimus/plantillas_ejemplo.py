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

CLAVES_EJEMPLO = ("website", "api", "red-ad", "wifi", "pc", "movil")

# nombre, categoria, descripcion, objetivo (meta), contrato_nombre,
# referencia y otorgada_por por idioma. La categoría coincide con los
# chips del asistente en cada idioma.
_TEXTOS = {
    "es": {
        "website": (
            "Ejemplo · Website intenso", "Web",
            "Prueba web intensa autorizada sobre el host exacto del "
            "contrato: crawl con navegador headless (JS/DOM), cabeceras "
            "y TLS, rutas y formularios, inyección con sqlmap sobre "
            "parámetros reales, XSS, autenticación, control de acceso y "
            "exposición de información, con evidencia redactada y 10 "
            "req/s de ejemplo. Sustituye ejemplo.invalid por tu dominio "
            "autorizado y ajusta autorización y ventana antes de crear "
            "el encargo.",
            "Confirmar qué vulnerabilidades web son explotables dentro "
            "del alcance y entregar hallazgos con severidad, evidencia "
            "y corrección recomendada.",
            "Ejemplo website autorizado",
            "EJEMPLO: sustituir por la referencia de la autorización "
            "escrita del propietario del sitio",
            "EJEMPLO: nombre de quien autoriza"),
        "api": (
            "Ejemplo · API REST/GraphQL", "API",
            "Prueba intensa autorizada de una API REST/GraphQL: descubrimiento "
            "de rutas y esquema, introspección GraphQL, autenticación y JWT, "
            "control de acceso por objeto y función (BOLA/BFLA), inyección en "
            "parámetros reales y exposición de datos, con evidencia redactada "
            "y 10 req/s de ejemplo. Sustituye api.ejemplo.invalid por tu API "
            "autorizada y ajusta autorización y ventana.",
            "Confirmar qué fallos de autorización e inyección de la API son "
            "explotables dentro del alcance y entregar hallazgos con "
            "severidad, evidencia y corrección.",
            "Ejemplo API autorizada",
            "EJEMPLO: sustituir por la referencia de la autorización escrita "
            "del propietario de la API",
            "EJEMPLO: nombre de quien autoriza"),
        "pc": (
            "Ejemplo · PC / máquina intensa", "PC / máquina",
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
            "Ejemplo · WiFi / LAN con agente local", "WiFi",
            "Auditoría WiFi/LAN autorizada de tu propia red con el "
            "agente local (el VPS no tiene radio): escaneo WiFi pasivo "
            "del cifrado y la configuración del punto de acceso y "
            "clientes, e inventario de la LAN acotado al contrato, sin "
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
            "Ejemplo · Redes internas / AD intenso", "Red interna",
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
        "movil": (
            "Ejemplo · App móvil Android (dinámico)", "Móvil",
            "Análisis dinámico autorizado de una app Android: se "
            "instala y ejecuta en un emulador/dispositivo del sandbox, "
            "se verifica el hash del binario, se captura su tráfico "
            "hacia el backend autorizado (tabla de tráfico) y se "
            "confirman fallas en ejecución: almacenamiento local "
            "inseguro, secretos en logs, cleartext real, pinning "
            "ausente, componentes exportados invocables, deep links y "
            "WebView insegura. Sustituye com.ejemplo.app, el backend "
            "backend.ejemplo.invalid:8443 y el hash por los reales y "
            "ajusta autorización y ventana. Sin emulador se degrada al "
            "análisis estático de la Fase 11.",
            "Confirmar qué fallas dinámicas de la app y de su tráfico "
            "al backend son explotables dentro del alcance, con "
            "evidencia redactada y corrección.",
            "Ejemplo app móvil autorizada",
            "EJEMPLO: sustituir por la autorización escrita del "
            "propietario de la app y su backend",
            "EJEMPLO: nombre de quien autoriza"),
    },
    "en": {
        "website": (
            "Example · Intense website", "Web",
            "Authorized intense web test on the exact host in the "
            "contract: headless browser crawl (JS/DOM), headers and "
            "TLS, routes and forms, sqlmap injection on real "
            "parameters, XSS, authentication, access control and "
            "information exposure, with redacted evidence and 10 req/s "
            "example. Replace ejemplo.invalid with your authorized "
            "domain and adjust authorization and window before creating "
            "the engagement.",
            "Confirm which web vulnerabilities are exploitable within "
            "scope and deliver findings with severity, evidence and "
            "recommended fixes.",
            "Authorized website example",
            "EXAMPLE: replace with the site owner's written "
            "authorization reference",
            "EXAMPLE: name of who authorizes"),
        "api": (
            "Example · REST/GraphQL API", "API",
            "Authorized intense test of a REST/GraphQL API: route and schema "
            "discovery, GraphQL introspection, authentication and JWT, object- "
            "and function-level access control (BOLA/BFLA), injection on real "
            "parameters and data exposure, with redacted evidence and 10 "
            "req/s example. Replace api.ejemplo.invalid with your authorized "
            "API and adjust authorization and window.",
            "Confirm which API authorization and injection flaws are "
            "exploitable within scope and deliver findings with severity, "
            "evidence and fixes.",
            "Authorized API example",
            "EXAMPLE: replace with the API owner's written authorization "
            "reference",
            "EXAMPLE: name of who authorizes"),
        "pc": (
            "Example · Intense PC / machine", "PC / machine",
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
            "Example · WiFi / LAN with local agent", "WiFi",
            "Authorized WiFi/LAN audit of your own network with the "
            "local agent (the VPS has no radio): passive WiFi scan of "
            "encryption and access point and client configuration, plus "
            "a contract-scoped LAN inventory, without deauthentication "
            "or attacks on other networks. Replace the example SSID and "
            "BSSID with your network's and adjust authorization and "
            "window.",
            "Confirm your own network uses secure encryption and "
            "configuration and which settings to apply.",
            "Authorized own WiFi example",
            "EXAMPLE: replace with the WiFi network owner's "
            "authorization",
            "EXAMPLE: name of who authorizes"),
        "red-ad": (
            "Example · Intense internal network / AD", "Internal network",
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
        "movil": (
            "Example · Android mobile app (dynamic)", "Mobile",
            "Authorized dynamic analysis of an Android app: it is "
            "installed and run on a sandbox emulator/device, the "
            "binary hash is verified, its traffic to the authorized "
            "backend is captured (traffic table) and runtime flaws are "
            "confirmed: insecure local storage, secrets in logs, real "
            "cleartext, missing pinning, invokable exported components, "
            "deep links and insecure WebView. Replace com.ejemplo.app, "
            "the backend backend.ejemplo.invalid:8443 and the hash with "
            "the real ones and adjust authorization and window. Without "
            "an emulator it degrades to the Phase 11 static analysis.",
            "Confirm which dynamic flaws of the app and its backend "
            "traffic are exploitable in scope, with redacted evidence "
            "and remediation.",
            "Example authorized mobile app",
            "EXAMPLE: replace with the written authorization of the app "
            "and backend owner",
            "EXAMPLE: name of the authorizer"),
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
        "api": (
            "示例 · REST/GraphQL API", "API",
            "对 REST/GraphQL API 进行授权强度测试：路由与模式发现、GraphQL 自省、"
            "身份验证与 JWT、对象级与功能级访问控制（BOLA/BFLA）、对真实参数的注入"
            "以及数据暴露，证据已脱敏，示例速率 10 请求/秒。请将 api.ejemplo.invalid "
            "替换为你获授权的 API，并调整授权与时间窗口。",
            "确认范围内哪些 API 授权与注入缺陷可被利用，并交付包含严重程度、证据和"
            "修复建议的发现。",
            "授权 API 示例",
            "示例：替换为 API 所有者的书面授权编号",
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
        "movil": (
            "示例 · Android 移动应用（动态）", "移动端",
            "对 Android 应用的授权动态分析：在沙箱的模拟器/设备上安装并"
            "运行，校验二进制哈希，捕获其到授权后端的流量（流量表），并"
            "在运行时确认缺陷：本地存储不安全、日志含密钥、明文传输、缺少"
            "证书固定、可被调用的导出组件、深链接与不安全的 WebView。请将"
            " com.ejemplo.app、后端 backend.ejemplo.invalid:8443 和哈希替换"
            "为真实值，并调整授权与时间窗。没有模拟器时降级为第 11 阶段的"
            "静态分析。",
            "在范围内确认该应用及其后端流量中哪些动态缺陷可被利用，并给出"
            "脱敏证据与修复建议。",
            "示例 授权移动应用",
            "示例：替换为应用及其后端所有者的书面授权",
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
        "api": (
            "Exemplo · API REST/GraphQL", "API",
            "Teste intenso autorizado de uma API REST/GraphQL: descoberta de "
            "rotas e esquema, introspecção GraphQL, autenticação e JWT, "
            "controle de acesso por objeto e função (BOLA/BFLA), injeção em "
            "parâmetros reais e exposição de dados, com evidência redigida e "
            "10 req/s de exemplo. Substitua api.ejemplo.invalid pela sua API "
            "autorizada e ajuste autorização e janela.",
            "Confirmar quais falhas de autorização e injeção da API são "
            "exploráveis no escopo e entregar achados com severidade, "
            "evidência e correção.",
            "Exemplo API autorizada",
            "EXEMPLO: substituir pela referência da autorização escrita do "
            "proprietário da API",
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
        "movil": (
            "Exemplo · App móvel Android (dinâmico)", "Móvel",
            "Análise dinâmica autorizada de um app Android: é instalado "
            "e executado num emulador/dispositivo do sandbox, o hash do "
            "binário é verificado, o tráfego para o backend autorizado é "
            "capturado (tabela de tráfego) e falhas em execução são "
            "confirmadas: armazenamento local inseguro, segredos em "
            "logs, cleartext real, pinning ausente, componentes "
            "exportados invocáveis, deep links e WebView insegura. "
            "Substitua com.ejemplo.app, o backend "
            "backend.ejemplo.invalid:8443 e o hash pelos reais e ajuste "
            "autorização e janela. Sem emulador degrada para a análise "
            "estática da Fase 11.",
            "Confirmar quais falhas dinâmicas do app e do seu tráfego ao "
            "backend são exploráveis no escopo, com evidência redigida e "
            "correção.",
            "Exemplo app móvel autorizado",
            "EXEMPLO: substituir pela autorização escrita do dono do app "
            "e do backend",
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
        "api": (
            "Exemple · API REST/GraphQL", "API",
            "Test intensif autorisé d'une API REST/GraphQL : découverte des "
            "routes et du schéma, introspection GraphQL, authentification et "
            "JWT, contrôle d'accès par objet et fonction (BOLA/BFLA), "
            "injection sur des paramètres réels et exposition de données, avec "
            "preuves expurgées et 10 req/s d'exemple. Remplace "
            "api.ejemplo.invalid par ton API autorisée et ajuste "
            "l'autorisation et la fenêtre.",
            "Confirmer quelles failles d'autorisation et d'injection de l'API "
            "sont exploitables dans le périmètre et livrer des constats avec "
            "gravité, preuve et correctif.",
            "Exemple API autorisée",
            "EXEMPLE : remplacer par la référence de l'autorisation écrite du "
            "propriétaire de l'API",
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
        "movil": (
            "Exemple · App mobile Android (dynamique)", "Mobile",
            "Analyse dynamique autorisée d'une app Android : elle est "
            "installée et exécutée sur un émulateur/appareil du sandbox, "
            "le hash du binaire est vérifié, son trafic vers le backend "
            "autorisé est capturé (table de trafic) et des failles à "
            "l'exécution sont confirmées : stockage local non sûr, "
            "secrets dans les journaux, clair réel, pinning absent, "
            "composants exportés invocables, deep links et WebView non "
            "sûre. Remplacez com.ejemplo.app, le backend "
            "backend.ejemplo.invalid:8443 et le hash par les vrais et "
            "ajustez autorisation et fenêtre. Sans émulateur, dégrade "
            "vers l'analyse statique de la Phase 11.",
            "Confirmer quelles failles dynamiques de l'app et de son "
            "trafic backend sont exploitables dans le périmètre, avec "
            "preuve expurgée et correction.",
            "Exemple app mobile autorisée",
            "EXEMPLE : remplacer par l'autorisation écrite du "
            "propriétaire de l'app et du backend",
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
        "api": (
            "Beispiel · REST/GraphQL-API", "API",
            "Autorisierter intensiver Test einer REST/GraphQL-API: Routen- und "
            "Schema-Erkennung, GraphQL-Introspektion, Authentifizierung und "
            "JWT, Zugriffskontrolle auf Objekt- und Funktionsebene "
            "(BOLA/BFLA), Injektion in echte Parameter und Datenexposition, "
            "mit redigierten Belegen und 10 Anfragen/s als Beispiel. Ersetze "
            "api.ejemplo.invalid durch deine autorisierte API und passe "
            "Autorisierung und Zeitfenster an.",
            "Bestätigen, welche Autorisierungs- und Injektionsfehler der API "
            "im Rahmen ausnutzbar sind, und Befunde mit Schweregrad, Belegen "
            "und Korrekturen liefern.",
            "Beispiel autorisierte API",
            "BEISPIEL: durch die schriftliche Autorisierungsreferenz des "
            "API-Eigentümers ersetzen",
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
        "movil": (
            "Beispiel · Android-App (dynamisch)", "Mobil",
            "Autorisierte dynamische Analyse einer Android-App: Sie "
            "wird auf einem Emulator/Gerät der Sandbox installiert und "
            "ausgeführt, der Binär-Hash wird geprüft, ihr Verkehr zum "
            "autorisierten Backend wird erfasst (Verkehrstabelle) und "
            "Laufzeitfehler werden bestätigt: unsicherer lokaler "
            "Speicher, Secrets in Logs, echtes Cleartext, fehlendes "
            "Pinning, aufrufbare exportierte Komponenten, Deep Links und "
            "unsichere WebView. Ersetze com.ejemplo.app, das Backend "
            "backend.ejemplo.invalid:8443 und den Hash durch die echten "
            "und passe Autorisierung und Fenster an. Ohne Emulator "
            "degradiert es zur statischen Analyse der Phase 11.",
            "Bestätigen, welche dynamischen Fehler der App und ihres "
            "Backend-Verkehrs im Rahmen ausnutzbar sind, mit "
            "redigiertem Nachweis und Korrektur.",
            "Beispiel autorisierte mobile App",
            "BEISPIEL: durch die schriftliche Autorisierung des App- und "
            "Backend-Eigentümers ersetzen",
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
        "ritmo": 10, "presupuesto": 1.50, "concurrencia": 3,
        "iteraciones": 5, "tiempo": 90, "modo": "cobertura",
        "cobertura": 100, "intensidad": "intenso",
    },
    "api": {
        "objetivos": [{"tipo": "dominio", "valor": "api.ejemplo.invalid",
                       "puertos": [443]}],
        "permitidas": ["reconocimiento", "explotacion", "reporte"],
        "prohibidas": ["dos", "fuerza_bruta", "exfiltracion",
                       "destruccion_datos", "post_explotacion",
                       "salir_del_alcance"],
        "ritmo": 10, "presupuesto": 1.50, "concurrencia": 3,
        "iteraciones": 5, "tiempo": 90, "modo": "cobertura",
        "cobertura": 100, "intensidad": "intenso",
    },
    "pc": {
        "objetivos": [{"tipo": "ip", "valor": "10.77.20.10",
                       "puertos": [22, 80, 135, 139, 445, 3389,
                                   5985, 5986]}],
        "permitidas": ["reconocimiento", "explotacion", "reporte"],
        "prohibidas": ["dos", "fuerza_bruta", "exfiltracion",
                       "destruccion_datos", "persistencia",
                       "salir_del_alcance"],
        "ritmo": 4, "presupuesto": 1.00, "concurrencia": 2,
        "iteraciones": 4, "tiempo": 90, "modo": "cobertura",
        "cobertura": 100, "intensidad": "intenso",
    },
    "wifi": {
        "objetivos": [{"tipo": "wifi", "valor": "RED-EJEMPLO.invalid",
                       "bssid": "02:00:00:00:00:01"}],
        "permitidas": ["reconocimiento", "reporte"],
        "prohibidas": ["dos", "desautenticacion", "fuerza_bruta",
                       "exfiltracion", "destruccion_datos",
                       "salir_del_alcance"],
        "ritmo": 2, "presupuesto": 0.50, "concurrencia": 1,
        "iteraciones": 3, "tiempo": 60, "modo": "cobertura",
        "cobertura": 100, "intensidad": "suave",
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
        "ritmo": 8, "presupuesto": 1.50, "concurrencia": 3,
        "iteraciones": 4, "tiempo": 150, "modo": "cobertura",
        "cobertura": 100, "intensidad": "intenso",
    },
    "movil": {
        "objetivos": [{
            "tipo": "movil", "valor": "com.ejemplo.app",
            "plataforma": "android",
            "binario_sha256": "0" * 64,
            "backend": {"host": "backend.ejemplo.invalid", "puerto": 8443},
        }],
        "permitidas": ["reconocimiento", "explotacion", "reporte"],
        "prohibidas": ["dos", "fuerza_bruta", "exfiltracion",
                       "destruccion_datos", "persistencia",
                       "salir_del_alcance"],
        "ritmo": 5, "presupuesto": 1.00, "concurrencia": 1,
        "iteraciones": 3, "tiempo": 90, "modo": "cobertura",
        "cobertura": 100, "intensidad": "intenso",
    },
}


# -- Fase W18: playbooks por escenario -------------------------------------
# Un playbook es un preset que PARTE de una plantilla ejemplo y solo ajusta
# el enfoque (modo, cobertura, iteraciones, tope, tiempo), sin relajar jamás
# las acciones prohibidas ni el carácter de placeholder del objetivo. Reusa
# todo el contrato de la plantilla base y su ventana vigente.
CLAVES_PLAYBOOK = ("bug-bounty", "owasp-top10", "api-security",
                   "ctf-solver")

_PLAYBOOKS = {
    "bug-bounty": {
        "base": "website", "escenario": "bug-bounty",
        "modo": "meta", "cobertura": 60, "iteraciones": 6,
        "presupuesto": 2.00, "tiempo": 120, "intensidad": "intenso",
    },
    "owasp-top10": {
        "base": "website", "escenario": "owasp-top10",
        "modo": "cobertura", "cobertura": 100, "iteraciones": 5,
        "presupuesto": 2.00, "tiempo": 150, "intensidad": "intenso",
    },
    "api-security": {
        "base": "api", "escenario": "api-security",
        "modo": "cobertura", "cobertura": 100, "iteraciones": 5,
        "presupuesto": 2.00, "tiempo": 120, "intensidad": "intenso",
    },
    "ctf-solver": {
        "base": "website", "escenario": "ctf-solver",
        "modo": "meta", "cobertura": 40, "iteraciones": 8,
        "presupuesto": 1.50, "tiempo": 120, "intensidad": "intenso",
    },
}

# nombre, descripcion por idioma. La categoría, el objetivo, la
# referencia y la autorización se heredan de la plantilla base.
_TEXTOS_PB = {
    "es": {
        "bug-bounty": (
            "Playbook · Bug bounty web",
            "Caza de impacto alto al estilo bug bounty sobre el host "
            "autorizado: prioriza explotar lo más grave primero (modo "
            "meta), confirma con evidencia y para. Sobre la plantilla "
            "Website; sin DoS ni fuerza bruta."),
        "owasp-top10": (
            "Playbook · OWASP Top 10",
            "Recorrido metódico de las diez categorías OWASP Web con "
            "cobertura completa sobre el host autorizado. Sobre la "
            "plantilla Website; evidencia por categoría."),
        "api-security": (
            "Playbook · Seguridad de API",
            "Enfoque OWASP API: autorización por objeto y función "
            "(BOLA/BFLA), introspección GraphQL, JWT e inyección sobre "
            "la API autorizada. Sobre la plantilla API."),
        "ctf-solver": (
            "Playbook · Resolver CTF (lab)",
            "Exploración agresiva de un reto de laboratorio propio: "
            "muchas iteraciones hacia la meta, alcance acotado al "
            "objetivo. Sobre la plantilla Website; solo laboratorio "
            "autorizado."),
    },
    "en": {
        "bug-bounty": (
            "Playbook · Web bug bounty",
            "Bug-bounty-style high-impact hunting on the authorized "
            "host: exploit the most severe first (goal mode), confirm "
            "with evidence and stop. Built on the Website template; no "
            "DoS or brute force."),
        "owasp-top10": (
            "Playbook · OWASP Top 10",
            "Methodical sweep of the ten OWASP Web categories with full "
            "coverage on the authorized host. Built on the Website "
            "template; evidence per category."),
        "api-security": (
            "Playbook · API security",
            "OWASP API focus: object- and function-level authorization "
            "(BOLA/BFLA), GraphQL introspection, JWT and injection on "
            "the authorized API. Built on the API template."),
        "ctf-solver": (
            "Playbook · CTF solver (lab)",
            "Aggressive exploration of your own lab challenge: many "
            "iterations toward the goal, scope bounded to the target. "
            "Built on the Website template; authorized lab only."),
    },
    "zh-CN": {
        "bug-bounty": (
            "剧本 · Web 漏洞赏金",
            "在授权主机上以漏洞赏金方式猎取高影响问题：优先利用最严重的"
            "问题（目标模式），用证据确认后停止。基于 Website 模板；不含"
            "拒绝服务或暴力破解。"),
        "owasp-top10": (
            "剧本 · OWASP 十大",
            "在授权主机上按方法完整覆盖 OWASP Web 十大类别。基于 Website "
            "模板；逐类保留证据。"),
        "api-security": (
            "剧本 · API 安全",
            "OWASP API 侧重：对象级与功能级授权（BOLA/BFLA）、GraphQL "
            "自省、JWT 与注入，针对授权 API。基于 API 模板。"),
        "ctf-solver": (
            "剧本 · CTF 解题（实验）",
            "对自有实验靶标的激进探索：朝目标进行多轮迭代，范围限定在"
            "目标内。基于 Website 模板；仅限授权实验。"),
    },
    "pt-BR": {
        "bug-bounty": (
            "Playbook · Bug bounty web",
            "Caça de alto impacto no estilo bug bounty no host "
            "autorizado: explora primeiro o mais grave (modo meta), "
            "confirma com evidência e para. Sobre o modelo Website; "
            "sem DoS nem força bruta."),
        "owasp-top10": (
            "Playbook · OWASP Top 10",
            "Varredura metódica das dez categorias OWASP Web com "
            "cobertura completa no host autorizado. Sobre o modelo "
            "Website; evidência por categoria."),
        "api-security": (
            "Playbook · Segurança de API",
            "Foco OWASP API: autorização por objeto e função "
            "(BOLA/BFLA), introspecção GraphQL, JWT e injeção na API "
            "autorizada. Sobre o modelo API."),
        "ctf-solver": (
            "Playbook · Resolver CTF (lab)",
            "Exploração agressiva de um desafio de laboratório próprio: "
            "muitas iterações rumo à meta, escopo limitado ao alvo. "
            "Sobre o modelo Website; só laboratório autorizado."),
    },
    "fr": {
        "bug-bounty": (
            "Playbook · Bug bounty web",
            "Chasse à fort impact facon bug bounty sur l'hote "
            "autorisé : exploiter d'abord le plus grave (mode "
            "objectif), confirmer par la preuve et s'arreter. Sur le "
            "modele Site web ; sans DoS ni force brute."),
        "owasp-top10": (
            "Playbook · OWASP Top 10",
            "Parcours méthodique des dix catégories OWASP Web avec "
            "couverture complete sur l'hote autorisé. Sur le modele "
            "Site web ; preuve par catégorie."),
        "api-security": (
            "Playbook · Sécurité d'API",
            "Focus OWASP API : autorisation par objet et par fonction "
            "(BOLA/BFLA), introspection GraphQL, JWT et injection sur "
            "l'API autorisée. Sur le modele API."),
        "ctf-solver": (
            "Playbook · Résoudre un CTF (labo)",
            "Exploration agressive d'un défi de laboratoire propre : "
            "nombreuses itérations vers l'objectif, périmetre borné a "
            "la cible. Sur le modele Site web ; labo autorisé "
            "uniquement."),
    },
    "de": {
        "bug-bounty": (
            "Playbook · Web-Bug-Bounty",
            "Bug-Bounty-artige Jagd auf hohe Wirkung am autorisierten "
            "Host: zuerst das Schwerste ausnutzen (Zielmodus), mit "
            "Belegen bestätigen und stoppen. Auf der Website-Vorlage; "
            "ohne DoS oder Brute Force."),
        "owasp-top10": (
            "Playbook · OWASP Top 10",
            "Methodischer Durchlauf der zehn OWASP-Web-Kategorien mit "
            "voller Abdeckung am autorisierten Host. Auf der "
            "Website-Vorlage; Belege je Kategorie."),
        "api-security": (
            "Playbook · API-Sicherheit",
            "OWASP-API-Fokus: Autorisierung auf Objekt- und "
            "Funktionsebene (BOLA/BFLA), GraphQL-Introspektion, JWT "
            "und Injection an der autorisierten API. Auf der "
            "API-Vorlage."),
        "ctf-solver": (
            "Playbook · CTF lösen (Labor)",
            "Aggressive Erkundung einer eigenen Laboraufgabe: viele "
            "Iterationen zum Ziel, Umfang auf das Ziel begrenzt. Auf "
            "der Website-Vorlage; nur autorisiertes Labor."),
    },
}


def _es_playbook(clave: str) -> bool:
    return clave in _PLAYBOOKS


def plantilla_ejemplo(clave: str, lang: str = "es",
                      ahora: datetime | None = None) -> PlantillaEncargo:
    """Ejemplo listo para aplicar; contrato válido y editable.

    La ventana nace vigente (hoy → +30 días, UTC) para que el
    asistente lo reconozca; sigue siendo editable en el JSON. Las
    claves de playbook (Fase W18) parten de su plantilla base y solo
    ajustan el enfoque.
    """
    if _es_playbook(clave):
        return _playbook(clave, lang, ahora)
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
            "intensidad": definicion.get("intensidad", "suave"),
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


def _playbook(clave: str, lang: str = "es",
              ahora: datetime | None = None) -> PlantillaEncargo:
    """Fase W18: preset de escenario sobre una plantilla base.

    Reusa el contrato y la ventana de la plantilla base y solo ajusta
    el enfoque (modo, cobertura, iteraciones, tope, tiempo). No relaja
    las acciones prohibidas ni cambia el carácter de placeholder del
    objetivo.
    """
    pb = _PLAYBOOKS[clave]
    base = plantilla_ejemplo(pb["base"], lang, ahora)
    textos = _TEXTOS_PB.get(lang) or _TEXTOS_PB["es"]
    nombre, descripcion = textos[clave]
    config = dict(base.configuracion or {})
    config.update({
        "nombre_encargo": nombre,
        "objetivo": config.get("objetivo", ""),
        "modo": pb["modo"],
        "intensidad": pb.get("intensidad", config.get("intensidad")),
        "cobertura_activos": pb["cobertura"],
        "iteraciones": pb["iteraciones"],
        "tiempo_limite_min": pb["tiempo"],
        "ejemplo": clave,
        "playbook": pb["escenario"],
    })
    contrato = dict(base.contrato)
    contrato["nombre"] = nombre
    validar_contrato(contrato)
    return PlantillaEncargo(
        id=0, empresa_id=0, nombre=nombre, descripcion=descripcion,
        contrato=contrato, presupuesto_usd=pb["presupuesto"],
        concurrencia=base.concurrencia, iteraciones=pb["iteraciones"],
        modelo=base.modelo, creado="", actualizado="",
        configuracion=config)


def playbooks_ejemplo(lang: str = "es",
                      ahora: datetime | None = None) -> list:
    return [plantilla_ejemplo(clave, lang, ahora)
            for clave in CLAVES_PLAYBOOK]
