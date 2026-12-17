# 🛡️ File Integrity Monitor

Monitor de integridad de archivos en Python (solo librería estándar). Crea una línea base con hashes **SHA-256** de un directorio y detecta archivos **modificados, nuevos o eliminados** — el mismo principio de herramientas como Tripwire, AIDE u OSSEC, útil para detectar manipulación o malware.

## 🚀 Uso

```bash
python3 fim.py init  ./carpeta     # crea baseline.json
python3 fim.py check ./carpeta     # compara contra la baseline
```

El comando `check` termina con código `0` si todo está íntegro y `1` si hay cambios, así que se puede usar en cron o CI.

## 🧪 Ejemplo

```
$ python3 fim.py check ./demo
[MODIFICADO] config.txt
[ELIMINADO]  notas.txt
[NUEVO]      sospechoso.sh

Resumen: 1 modificado(s), 1 eliminado(s), 1 nuevo(s)
```

## 📁 Estructura

```
file-integrity-monitor/
├── fim.py
└── README.md
```

## 🗺️ Próximos pasos

- Firmar la baseline (HMAC) para detectar manipulación de la propia baseline
- Modo vigilancia continua (watchdog) y alertas por correo
- Exportar reportes a JSON/CSV
