import json
import os
from datetime import datetime

import pandas as pd
import matplotlib.pyplot as plt
import requests
import seaborn as sns

LOG_FILE = "logs/eve.json"
REPORT_FILE = "reports/threat_report.json"
CHART_FILE = "reports/threat_chart.png"

SUSPICIOUS_THRESHOLD = 2
CRITICAL_SEVERITY = 1

def load_suricata_logs(path: str) -> pd.DataFrame:
    print(f"[1/4] Загрузка логов Suricata из {path}...")
    events = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                events.append(json.loads(line))

    df = pd.json_normalize(events)
    print(f"      Загружено событий: {len(df)}")
    return df


def query_ip_api(ip: str) -> dict:
    url = f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,org,as,query"
    try:
        response = requests.get(url, timeout=5)
        response.raise_for_status()
        data = response.json()
        if data.get("status") == "success":
            return data
    except requests.RequestException as e:
        print(f"      Ошибка запроса к ip-api.com для {ip}: {e}")
    return {"status": "fail", "query": ip}


def enrich_with_ip_api(df: pd.DataFrame) -> pd.DataFrame:
    print("[2/4] Запрос данных из ip-api.com для уникальных IP...")
    unique_ips = df["src_ip"].dropna().unique().tolist()
    ip_info = {}
    for ip in unique_ips:
        info = query_ip_api(ip)
        ip_info[ip] = info
        print(f"      IP {ip}: {info.get('country', 'N/A')}, {info.get('isp', 'N/A')}")

    df["country"] = df["src_ip"].map(lambda ip: ip_info.get(ip, {}).get("country", "N/A"))
    df["isp"] = df["src_ip"].map(lambda ip: ip_info.get(ip, {}).get("isp", "N/A"))
    return df

def analyze_threats(df: pd.DataFrame) -> tuple:
    print("[3/4] Анализ угроз...")

    ip_counts = df["src_ip"].value_counts().reset_index()
    ip_counts.columns = ["src_ip", "event_count"]

    suspicious_ips = ip_counts[ip_counts["event_count"] >= SUSPICIOUS_THRESHOLD]

    critical_events = df[df["alert.severity"] == CRITICAL_SEVERITY]

    print(f"      Найдено подозрительных IP: {len(suspicious_ips)}")
    print(f"      Найдено критических событий: {len(critical_events)}")
    return suspicious_ips, critical_events

def respond_to_threats(suspicious_ips: pd.DataFrame,
                       critical_events: pd.DataFrame) -> list:
    print("[4/4] Реагирование на угрозы...")
    actions = []
    for _, row in suspicious_ips.iterrows():
        ip = row["src_ip"]
        count = row["event_count"]
        action = {
            "action": "block_ip",
            "ip": ip,
            "reason": f"Превышен порог событий ({count} >= {SUSPICIOUS_THRESHOLD})",
            "timestamp": datetime.utcnow().isoformat() + "Z",
        }
        actions.append(action)
        print(f"      БЛОКИРОВКА IP: {ip} (событий: {count})")
    for _, row in critical_events.iterrows():
        action = {
            "action": "send_alert",
            "src_ip": row["src_ip"],
            "dest_ip": row.get("dest_ip", "N/A"),
            "signature": row.get("alert.signature", "N/A"),
            "severity": row.get("alert.severity"),
            "timestamp": row.get("timestamp", datetime.utcnow().isoformat() + "Z"),
            "message": f"КРИТИЧЕСКАЯ УГРОЗА: {row.get('alert.signature', 'N/A')}",
        }
        actions.append(action)
        print(f"      УВЕДОМЛЕНИЕ: {action['message']} (от {row['src_ip']})")

    return actions

def save_report(df: pd.DataFrame,
                suspicious_ips: pd.DataFrame,
                critical_events: pd.DataFrame,
                actions: list,
                report_path: str):
    os.makedirs(os.path.dirname(report_path), exist_ok=True)

    report = {
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "summary": {
            "total_events": len(df),
            "suspicious_ips_count": len(suspicious_ips),
            "critical_events_count": len(critical_events),
            "actions_taken": len(actions),
        },
        "suspicious_ips": suspicious_ips.to_dict(orient="records"),
        "critical_events": critical_events.to_dict(orient="records"),
        "actions": actions,
    }

    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2, default=str)
    print(f"      Отчёт сохранён: {report_path}")


def build_chart(df: pd.DataFrame, chart_path: str):
    os.makedirs(os.path.dirname(chart_path), exist_ok=True)

    top_ips = df["src_ip"].value_counts().head(5)

    sns.set_style("whitegrid")
    plt.figure(figsize=(10, 6))
    palette = sns.color_palette("Reds_r", len(top_ips))
    ax = top_ips.plot(kind="bar", color=palette, edgecolor="black")

    plt.title("Топ-5 подозрительных IP-адресов по количеству событий",
              fontsize=14, fontweight="bold")
    plt.xlabel("IP-адрес", fontsize=12)
    plt.ylabel("Количество событий", fontsize=12)
    plt.xticks(rotation=30, ha="right")

    for p in ax.patches:
        ax.annotate(str(int(p.get_height())),
                    (p.get_x() + p.get_width() / 2, p.get_height()),
                    ha="center", va="bottom", fontsize=10, fontweight="bold")

    plt.tight_layout()
    plt.savefig(chart_path, dpi=150)
    plt.close()
    print(f"      График сохранён: {chart_path}")

def main():
    print("=" * 60)
    print("  СИСТЕМА МОНИТОРИНГА И РЕАГИРОВАНИЯ НА УГРОЗЫ")
    print("=" * 60)

    # Этап 1: сбор данных
    df = load_suricata_logs(LOG_FILE)
    df = enrich_with_ip_api(df)

    # Этап 2: анализ
    suspicious_ips, critical_events = analyze_threats(df)

    # Этап 3: реагирование
    actions = respond_to_threats(suspicious_ips, critical_events)

    # Этап 4: отчёт и график
    save_report(df, suspicious_ips, critical_events, actions, REPORT_FILE)
    build_chart(df, CHART_FILE)

    print("=" * 60)
    print(" ЗАДАНИЕ ВЫПОЛНЕНО УСПЕШНО")
    print("=" * 60)


if __name__ == "__main__":
    main()
