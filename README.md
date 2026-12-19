# threat_monitor
Простой инструмент на Python, который получает информацию об угрозах

Структура проекта: 

```
threat_monitor/
├── threat_monitor.py        # основной скрипт
├── logs/
│   └── eve.json             # пример логов Suricata
├── reports/
│   ├── threat_report.json   # отчёт (создаётся скриптом)
│   └── threat_chart.png     # график (создаётся скриптом)
└── README.md                # описание работы
```

Как запустить (Bash):
```
pip install requests pandas matplotlib seaborn
python threat_monitor.py
```

Описание работы:
1. Сбор данных - загрузка логов Suricata из файлы и запрос в публичном API ip-api.com (у VirusTotal с недавних пор блокируются TLS рукопожатия) для каждого уникального IP.
2. Анализ - находит подозрительные IP (превысившие порог событий=2) и критические события (severity=1).
3. Реагирование - вывод в консоль проведённых действий, отправка уведомлений о критических угрозах.

Отчёты и визуализацию сохраняет:

reports/threat_report.json - полный отчёт;

reports/threat_chart.png - график "Топ-5 подозрительных IP".
