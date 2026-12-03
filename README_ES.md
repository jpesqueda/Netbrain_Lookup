# Netbrain Lookup 1.0.4

Herramienta de solo consulta para localizar endpoints por IPv4, MAC, hostname o FQDN mediante NetBrain. Migración de la versión de desarrollo 2.6.4 RC4.

## Instalación
```powershell
py -m pip install -e .
Netbrain_Lookup --version
```
Después de publicar, `py -m pip install netbrain-lookup`.

## CLI y TUI
```powershell
Netbrain_Lookup --demo
Netbrain_Lookup
Netbrain_Lookup -ho 192.0.2.10 -u USERNAME
Netbrain_Lookup -hf examples/hosts.txt -u USERNAME -o Report.csv
Netbrain_Lookup -hf examples/hosts.txt --interactive
Netbrain_Lookup -hf examples/hosts.txt --workers 5 --fast
Netbrain_Lookup --oneip-info -u USERNAME
```
--demo abre resultados simulados, sin conexión ni reportes. Sin argumentos abre Textual en la terminal integrada de VS Code o Windows Terminal. Con argumentos usa CLI; --interactive fuerza TUI. Password oculto. Si existen varios tenants/domains, selecciónalos durante la autenticación en terminal antes de abrir Textual. Si existe un log de un intento fallido, selecciona overwrite o cambia la ruta.

Modo automatizado: especifica --url, -u, -ho/-hf, --tenant/--domain si hay varias opciones, --non-interactive y proporciona NETBRAIN_PASSWORD mediante un mecanismo de secretos. No guardes contraseñas en comandos o archivos. TLS por defecto; --ca-file para CA corporativa; --insecure solo para laboratorio.

Fast deshabilita la verificación secundaria MAC; Standard la habilita; Deep añade el escaneo global opcional para IP. No garantiza cobertura completa. Workers 1-20, default 5; auto MAC notation fuerza ejecución secuencial. Fallback de particiones es secuencial.

CSV + LOG solo con -o; JSON opcional con --raw-json ruta.json. Los resultados son datos almacenados por NetBrain y no prueban conectividad actual. La TUI mantiene filtros y secciones contraíbles, sin modificar los reportes. Exit durante búsqueda se deshabilita lógicamente para permitir limpieza de sesión.

Limitaciones: entrada TXT; cobertura según los datos de NetBrain. El motor conserva coincidencias directas distintas y añade match_count/match_index; el fallback puede detenerse al resolver todas las MAC, por lo que no garantiza descubrir todas las coincidencias posibles. No incluye Excel ni perfiles persistentes. Pruebas live requeridas antes de producción.

## 1.0.1

`Netbrain_Lookup -ho 192.0.2.10 -u USERNAME` displays results only / solo muestra resultados. `-o Report.csv` saves CSV and LOG / guarda CSV y LOG. `--log Debug.log` saves only diagnostics / solo diagnóstico. `--interactive --prompt-password` reads the password with getpass before opening the interface, for troubleshooting HTTP 401; it does not guarantee authentication. The TUI supports Authentication ID and optional password visibility. No credentials are written to reports intentionally. Do not share sensitive runtime data.

## Configuración persistente (1.0.2)

```powershell
Netbrain_Lookup --init-config
Netbrain_Lookup --edit-config
Netbrain_Lookup --show-config
```

Edita la URL y, opcionalmente, usuario, tenant y domain en
`%USERPROFILE%\.netbrain_lookup\config.yaml` (en otros sistemas: `~/.netbrain_lookup/config.yaml`).
Consulta `examples/config.example.yaml`. No se admiten contraseñas ni tokens.
Luego ejecuta `Netbrain_Lookup -ho 192.0.2.10` o `Netbrain_Lookup -hf hosts.txt`.
Los argumentos CLI tienen prioridad sobre el YAML. `--config lab.yaml` sustituye el archivo
por defecto; `--no-config` lo ignora. `--secure` reactiva la verificación TLS si se guardó
insecure: true. La interfaz carga el mismo archivo y permite guardar explícitamente
sus campos no secretos con **Save configuration**. No se guardan IP/MAC de búsqueda,
rutas de reportes, passwords ni tokens. El modo demo no lee ni guarda configuración.

## Búsqueda por hostname y modos de interfaz

Búsqueda por hostname/FQDN, IP y MAC mezclados. `--wildcard` permite comodines de inventario administrado; `--resolve-dns` habilita resolución DNS local opcional y correlación por IP. Desde v1.0.4, la CLI siempre usa Rich: tabla estática de nueve columnas, progreso, resumen y salida automática. Textual solo se abre sin argumentos, con `--interactive` o con `--demo`. Los bloques contraíbles y filtros se conservan en Textual. Los valores antiguos `--view blocks` y `view: blocks` siguen siendo aceptados por compatibilidad, pero se tratan como classic y no abren Textual. El modo Textual completo autentica antes de abrir la interfaz y reutiliza la sesión; cierre al salir. El login inicial ocurre antes del log de cada búsqueda. Validación real pendiente.
