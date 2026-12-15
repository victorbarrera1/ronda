"""Plain-language wording for each finding, in English and Spanish.

Used by the template report (no model needed) and as the reference the model's
own wording is checked against. Keys match finding ids, or their prefix.
"""

from __future__ import annotations

from ronda.models import Finding

# key: (title, why it matters, what to do, who)
EN: dict[str, tuple[str, str, str, str]] = {
    "https.unreachable": (
        "The site does not open over HTTPS",
        "Browsers mark the site as not secure and anything visitors type can be read on the way.",
        "Turn on HTTPS with a free certificate.",
        "hosting",
    ),
    "https.no_redirect": (
        "Visitors can land on the insecure version",
        "Someone who types the address without https stays on an unprotected page.",
        "Redirect every http:// address to https://.",
        "developer",
    ),
    "tls.expiring": (
        "The security certificate expires in {days_left} days",
        "When it expires, browsers show a full-page warning and most visitors leave.",
        "Renew it now and make sure renewal is automatic.",
        "hosting",
    ),
    "tls.expired": (
        "The security certificate has expired",
        "Browsers are blocking the site with a warning right now.",
        "Renew the certificate today.",
        "hosting",
    ),
    "tls.untrusted": (
        "Browsers do not trust the security certificate",
        "Visitors see a warning page instead of the site.",
        "Install a valid certificate for this exact address.",
        "hosting",
    ),
    "tls.old_protocol": (
        "The site still accepts outdated encryption",
        "Old versions of TLS have known weaknesses.",
        "Allow only TLS 1.2 and 1.3.",
        "hosting",
    ),
    "headers.missing.strict-transport-security": (
        "Browsers are not told to always use the secure version",
        "On public Wi-Fi, a visitor can be pushed to a fake insecure copy of the site.",
        "Add the Strict-Transport-Security setting.",
        "developer",
    ),
    "headers.hsts.short": (
        "The always-use-HTTPS setting is very short",
        "Browsers forget the rule quickly, so the protection has gaps.",
        "Raise it to one year.",
        "developer",
    ),
    "headers.missing.content-security-policy": (
        "No limit on which scripts the site can run",
        "If someone injects code into a page, nothing stops it from running in visitors' browsers.",
        "Add a Content Security Policy, starting with a safe base.",
        "developer",
    ),
    "headers.csp.unsafe_inline": (
        "The script limit still allows inline code",
        "Injected inline scripts would still run.",
        "Move inline scripts to files or use nonces.",
        "developer",
    ),
    "headers.missing.x-frame-options": (
        "Other websites can show this site inside theirs",
        "A fake page can wrap the real one and trick visitors into clicking buttons.",
        "Block framing by other sites.",
        "developer",
    ),
    "headers.missing.x-content-type-options": (
        "Browsers may guess what a file is",
        "A file uploaded as an image could be run as a script.",
        "Add the X-Content-Type-Options: nosniff setting.",
        "developer",
    ),
    "headers.missing.referrer-policy": (
        "Full page addresses are shared with other sites",
        "Links to other sites can leak private parts of an address.",
        "Add a Referrer-Policy setting.",
        "developer",
    ),
    "headers.missing.permissions-policy": (
        "Unused browser features are not switched off",
        "It is an extra layer, not an urgent problem.",
        "Add a Permissions-Policy setting.",
        "developer",
    ),
    "headers.version_leak": (
        "The server shows which software version it runs",
        "It helps attackers look up known bugs for that exact version.",
        "Hide the version number in the server settings.",
        "developer",
    ),
    "cookies.secure": (
        "A cookie can travel without encryption",
        "On an insecure connection it could be copied.",
        "Mark the cookie as Secure.",
        "developer",
    ),
    "cookies.httponly": (
        "A login cookie can be read by scripts",
        "If a script is ever injected, it could steal visitors' sessions.",
        "Mark the cookie as HttpOnly.",
        "developer",
    ),
    "cookies.samesite": (
        "A cookie is sent along with requests from other sites",
        "This makes some forged-request attacks easier.",
        "Add SameSite=Lax to the cookie.",
        "developer",
    ),
    "exposure.git": (
        "The site's source code can be downloaded",
        "Anyone can copy the code and its history, including any password ever saved in it.",
        "Block the .git folder today and change any password that was in the code.",
        "developer",
    ),
    "exposure.env": (
        "The file with the site's passwords and keys is public",
        "Anyone can read it and use those keys: database, payments, email.",
        "Hide the file today and change every key and password in it.",
        "developer",
    ),
    "exposure.wp-config-backup": (
        "A backup with the database password is public",
        "Anyone can read the database password.",
        "Delete the backup and change the database password today.",
        "developer",
    ),
    "exposure.sql-dump": (
        "A copy of the database can be downloaded",
        "Customer data may already have been copied.",
        "Remove the file today and review whether you must notify anyone.",
        "developer",
    ),
    "exposure.phpinfo": (
        "A debug page shows the server's configuration",
        "It gives attackers a detailed map of the server.",
        "Delete the debug page.",
        "developer",
    ),
    "exposure.server-status": (
        "A status page shows live visitor activity",
        "It reveals which pages people visit and from where.",
        "Restrict the status page to the server itself.",
        "hosting",
    ),
    "exposure.ds-store": (
        "A system file lists the site's file names",
        "It can reveal hidden files and folders.",
        "Delete the .DS_Store files.",
        "developer",
    ),
    "exposure.no_security_txt": (
        "There is no contact for reporting security problems",
        "People who find a problem don't know whom to tell.",
        "Publish a security.txt file with a contact address.",
        "developer",
    ),
    "email.spf.missing": (
        "Nothing says which servers may send email for the domain",
        "Scammers can send emails that look like they come from you.",
        "Add an SPF record to the domain.",
        "you",
    ),
    "email.spf.multiple": (
        "The domain has conflicting email sender lists",
        "Mail providers ignore both, so the protection is off.",
        "Merge them into one SPF record.",
        "you",
    ),
    "email.spf.allow_all": (
        "The domain allows anyone to send email in its name",
        "Fake emails from your domain will pass the basic check.",
        "Change the end of the SPF record to -all.",
        "you",
    ),
    "email.spf.neutral": (
        "The email sender list doesn't reject strangers",
        "Fake emails are not clearly marked as fake.",
        "End the SPF record with -all or ~all.",
        "you",
    ),
    "email.dmarc.missing": (
        "Anyone can send email pretending to be the domain",
        "Customers can receive fake invoices or payment requests that look like yours.",
        "Add a DMARC record to the domain.",
        "you",
    ),
    "email.dmarc.monitor_only": (
        "Email spoofing is only being watched, not blocked",
        "Fake emails in your name still reach inboxes.",
        "Move DMARC to quarantine once reports look clean.",
        "you",
    ),
    "email.caa.missing": (
        "Any certificate company may issue certificates for the domain",
        "It is an extra layer, not an urgent problem.",
        "Add a CAA record naming your certificate company.",
        "you",
    ),
    "email.dns_error": (
        "The domain's DNS could not be checked this time",
        "The email checks will run again next time.",
        "No action unless it keeps happening.",
        "you",
    ),
    "ronda.check_failed": (
        "One check could not finish",
        "That part of the site was not reviewed this time.",
        "No action; ronda will try again.",
        "you",
    ),
}

ES: dict[str, tuple[str, str, str, str]] = {
    "https.unreachable": (
        "El sitio no abre con HTTPS",
        "Los navegadores lo marcan como no seguro y lo que escriben los visitantes viaja sin cifrar.",
        "Activar HTTPS con un certificado gratuito.",
        "hosting",
    ),
    "https.no_redirect": (
        "Los visitantes pueden quedar en la versión insegura",
        "Quien escribe la dirección sin https queda en una página sin protección.",
        "Redirigir toda dirección http:// a https://.",
        "developer",
    ),
    "tls.expiring": (
        "El certificado de seguridad vence en {days_left} días",
        "Cuando vence, el navegador muestra una advertencia a pantalla completa y la mayoría se va.",
        "Renovarlo ahora y dejar la renovación automática.",
        "hosting",
    ),
    "tls.expired": (
        "El certificado de seguridad está vencido",
        "Los navegadores están bloqueando el sitio con una advertencia en este momento.",
        "Renovar el certificado hoy.",
        "hosting",
    ),
    "tls.untrusted": (
        "Los navegadores no confían en el certificado",
        "Los visitantes ven una página de advertencia en vez del sitio.",
        "Instalar un certificado válido para esta dirección exacta.",
        "hosting",
    ),
    "tls.old_protocol": (
        "El sitio todavía acepta cifrado antiguo",
        "Las versiones viejas de TLS tienen debilidades conocidas.",
        "Permitir solo TLS 1.2 y 1.3.",
        "hosting",
    ),
    "headers.missing.strict-transport-security": (
        "No se le pide al navegador usar siempre la versión segura",
        "En un Wi-Fi público, alguien puede desviar al visitante a una copia falsa sin cifrar.",
        "Agregar el ajuste Strict-Transport-Security.",
        "developer",
    ),
    "headers.hsts.short": (
        "El ajuste para usar siempre HTTPS dura muy poco",
        "El navegador olvida la regla rápido y la protección queda con huecos.",
        "Subirlo a un año.",
        "developer",
    ),
    "headers.missing.content-security-policy": (
        "No hay límite para los scripts que puede ejecutar el sitio",
        "Si alguien inyecta código en una página, nada impide que corra en el navegador de los visitantes.",
        "Agregar una Content Security Policy, partiendo por una base segura.",
        "developer",
    ),
    "headers.csp.unsafe_inline": (
        "El límite de scripts todavía permite código incrustado",
        "Un script inyectado dentro de la página igual se ejecutaría.",
        "Pasar los scripts a archivos o usar nonces.",
        "developer",
    ),
    "headers.missing.x-frame-options": (
        "Otros sitios pueden mostrar este sitio dentro del suyo",
        "Una página falsa puede envolver la real y engañar al visitante para que haga clic.",
        "Bloquear que otros sitios lo incrusten.",
        "developer",
    ),
    "headers.missing.x-content-type-options": (
        "El navegador puede adivinar qué tipo de archivo es",
        "Un archivo subido como imagen podría ejecutarse como script.",
        "Agregar el ajuste X-Content-Type-Options: nosniff.",
        "developer",
    ),
    "headers.missing.referrer-policy": (
        "Las direcciones completas se comparten con otros sitios",
        "Los enlaces a otros sitios pueden filtrar partes privadas de una dirección.",
        "Agregar un ajuste Referrer-Policy.",
        "developer",
    ),
    "headers.missing.permissions-policy": (
        "Las funciones del navegador que no se usan no están apagadas",
        "Es una capa extra, no un problema urgente.",
        "Agregar un ajuste Permissions-Policy.",
        "developer",
    ),
    "headers.version_leak": (
        "El servidor muestra qué versión de software usa",
        "Le facilita a un atacante buscar fallas conocidas de esa versión exacta.",
        "Ocultar el número de versión en la configuración del servidor.",
        "developer",
    ),
    "cookies.secure": (
        "Una cookie puede viajar sin cifrar",
        "En una conexión insegura alguien podría copiarla.",
        "Marcar la cookie como Secure.",
        "developer",
    ),
    "cookies.httponly": (
        "Una cookie de sesión puede ser leída por scripts",
        "Si algún día se inyecta un script, podría robar la sesión de los visitantes.",
        "Marcar la cookie como HttpOnly.",
        "developer",
    ),
    "cookies.samesite": (
        "Una cookie se envía junto con pedidos desde otros sitios",
        "Eso facilita algunos ataques de pedidos falsificados.",
        "Agregar SameSite=Lax a la cookie.",
        "developer",
    ),
    "exposure.git": (
        "El código fuente del sitio se puede descargar",
        "Cualquiera puede copiar el código y su historial, con cualquier clave que se haya guardado ahí.",
        "Bloquear la carpeta .git hoy y cambiar toda clave que haya estado en el código.",
        "developer",
    ),
    "exposure.env": (
        "El archivo con las claves del sitio es público",
        "Cualquiera puede leerlo y usar esas claves: base de datos, pagos, correo.",
        "Ocultar el archivo hoy y cambiar todas las claves que contiene.",
        "developer",
    ),
    "exposure.wp-config-backup": (
        "Un respaldo con la clave de la base de datos es público",
        "Cualquiera puede leer la clave de la base de datos.",
        "Borrar el respaldo y cambiar la clave de la base de datos hoy.",
        "developer",
    ),
    "exposure.sql-dump": (
        "Se puede descargar una copia de la base de datos",
        "Puede que los datos de clientes ya se hayan copiado.",
        "Quitar el archivo hoy y revisar si hay que avisar a alguien.",
        "developer",
    ),
    "exposure.phpinfo": (
        "Una página de depuración muestra la configuración del servidor",
        "Le da a un atacante un mapa detallado del servidor.",
        "Borrar la página de depuración.",
        "developer",
    ),
    "exposure.server-status": (
        "Una página de estado muestra la actividad de los visitantes en vivo",
        "Revela qué páginas visita la gente y desde dónde.",
        "Restringir la página de estado al propio servidor.",
        "hosting",
    ),
    "exposure.ds-store": (
        "Un archivo del sistema lista los nombres de archivos del sitio",
        "Puede revelar archivos y carpetas ocultos.",
        "Borrar los archivos .DS_Store.",
        "developer",
    ),
    "exposure.no_security_txt": (
        "No hay un contacto para reportar problemas de seguridad",
        "Quien encuentre un problema no sabe a quién avisar.",
        "Publicar un archivo security.txt con un correo de contacto.",
        "developer",
    ),
    "email.spf.missing": (
        "Nada indica qué servidores pueden enviar correo por el dominio",
        "Un estafador puede enviar correos que parecen venir de ustedes.",
        "Agregar un registro SPF al dominio.",
        "you",
    ),
    "email.spf.multiple": (
        "El dominio tiene listas de remitentes que se contradicen",
        "Los proveedores de correo ignoran ambas y la protección queda apagada.",
        "Unirlas en un solo registro SPF.",
        "you",
    ),
    "email.spf.allow_all": (
        "El dominio permite que cualquiera envíe correos a su nombre",
        "Los correos falsos con su dominio pasan el control básico.",
        "Cambiar el final del registro SPF a -all.",
        "you",
    ),
    "email.spf.neutral": (
        "La lista de remitentes no rechaza a desconocidos",
        "Los correos falsos no quedan marcados claramente como falsos.",
        "Terminar el registro SPF en -all o ~all.",
        "you",
    ),
    "email.dmarc.missing": (
        "Cualquiera puede enviar correos haciéndose pasar por el dominio",
        "Sus clientes pueden recibir facturas o cobros falsos que parecen suyos.",
        "Agregar un registro DMARC al dominio.",
        "you",
    ),
    "email.dmarc.monitor_only": (
        "La suplantación de correo solo se observa, no se bloquea",
        "Los correos falsos a su nombre igual llegan a la bandeja de entrada.",
        "Pasar DMARC a quarantine cuando los reportes se vean limpios.",
        "you",
    ),
    "email.caa.missing": (
        "Cualquier empresa de certificados puede emitir certificados para el dominio",
        "Es una capa extra, no un problema urgente.",
        "Agregar un registro CAA con su empresa de certificados.",
        "you",
    ),
    "email.dns_error": (
        "Esta vez no se pudo revisar el DNS del dominio",
        "Los chequeos de correo se repiten en la próxima ronda.",
        "Nada que hacer, salvo que se repita.",
        "you",
    ),
    "ronda.check_failed": (
        "Un chequeo no alcanzó a terminar",
        "Esa parte del sitio no se revisó esta vez.",
        "Nada que hacer; ronda lo intenta de nuevo.",
        "you",
    ),
}

TABLES = {"en": EN, "es": ES}


def wording(finding: Finding, lang: str = "en") -> tuple[str, str, str, str]:
    """(title, why, what to do, who) for a finding, in ``lang``."""
    table = TABLES.get(lang, EN)
    key = finding.id
    while key and key not in table:
        key = key.rpartition(".")[0]
    if not key:
        return finding.title, finding.evidence, finding.fix, "developer"
    title, why, what, who = table[key]
    try:
        title = title.format(**finding.details)
    except (KeyError, IndexError):
        title = finding.title
    return title, why, what, who
