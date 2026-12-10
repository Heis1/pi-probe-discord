from __future__ import annotations

import os
import grp
import stat
from pathlib import Path
from urllib.parse import urlparse

from .models import AppConfig


DEFAULT_SPEEDTEST_MINUTES = 60
DEFAULT_FULL_REPORT_SCHEDULE = "03:30"
DEFAULT_CONFIG_DIR = Path("/etc/pi-probe-discord")
DEFAULT_DATA_DIR = Path("/var/lib/pi-probe-discord")
DEFAULT_CONFIG_FILE = DEFAULT_CONFIG_DIR / "pihole-update-discord.env"
DEFAULT_DB_PATH = DEFAULT_DATA_DIR / "pi_probe_discord.db"
DEFAULT_CHART_PATH = DEFAULT_DATA_DIR / "speed_chart.png"
DEFAULT_FIREWALL_CHART_PATH = DEFAULT_DATA_DIR / "firewall_snapshot.png"
DEFAULT_INTERACTIVE_DASHBOARD_PATH = DEFAULT_DATA_DIR / "dashboard" / "index.html"
DEFAULT_ROUTER_EVENTS_CSV = DEFAULT_DATA_DIR / "events" / "router_events.csv"
DEFAULT_ROUTER_EVENTS_JSON = DEFAULT_DATA_DIR / "events" / "router_events.json"
DEFAULT_PIHOLE_HOURLY_CSV = DEFAULT_DATA_DIR / "pihole" / "pihole_hourly.csv"
DEFAULT_PIHOLE_FTL_DB_PATH = Path("/etc/pihole/pihole-FTL.db")
DEFAULT_NMAP_INVENTORY_XML = DEFAULT_DATA_DIR / "nmap" / "latest.xml"
DEFAULT_NMAP_INVENTORY_JSON = DEFAULT_DATA_DIR / "nmap" / "latest.json"
DEFAULT_NMAP_EVENTS_JSON = DEFAULT_DATA_DIR / "nmap" / "events.json"
DEFAULT_NMAP_OVERRIDES_JSON = DEFAULT_DATA_DIR / "nmap" / "overrides.json"
DEFAULT_NMAP_STATE_JSON = DEFAULT_DATA_DIR / "nmap" / "state.json"
DEFAULT_TOPOLOGY_CACHE_JSON = DEFAULT_DATA_DIR / "topology" / "latest.json"
DEFAULT_ROUTER_WEBUI_SECRET_FILE = DEFAULT_CONFIG_DIR / "router-webui.env"
DEFAULT_ROUTER_WEBUI_CA_FILE = DEFAULT_CONFIG_DIR / "router-webui-ca.pem"
DEFAULT_NMAP_TARGETS = "192.168.1.0/24"
DEFAULT_NMAP_ARGUMENTS = "-Pn --top-ports 200 --min-rate 2000 --host-timeout 30s"
DEFAULT_FIREWALL_LOG_PATHS = ["/var/log/ufw.log", "/var/log/kern.log", "/var/log/syslog"]
DEFAULT_ROUTER_SNMP_LOG_PATH = "/var/log/snmptrapd.log"
DEFAULT_LOG_FILE = DEFAULT_DATA_DIR / "pihole-update-discord.log"
DEFAULT_KEEPALIVE_STATE_JSON = DEFAULT_DATA_DIR / "keepalive" / "latest.json"
DEFAULT_BOT_CONFIG_FILE = DEFAULT_CONFIG_DIR / "pi-probe-discord-bot.env"
DEFAULT_FORTIGATE_SECRET_FILE = DEFAULT_CONFIG_DIR / "fortigate.env"
DEFAULT_FORTIGATE_STATE_JSON = DEFAULT_DATA_DIR / "fortigate" / "latest.json"
DEFAULT_FORTIGATE_SYSLOG_FILE = DEFAULT_DATA_DIR / "fortigate-syslog" / "fortigate.log"
DEFAULT_WAN_BANDWIDTH_STATE_JSON = DEFAULT_DATA_DIR / "wan-bandwidth" / "latest.json"
DEFAULT_LG_THINQ_SECRET_FILE = DEFAULT_CONFIG_DIR / "lg-thinq.env"
DEFAULT_LG_THINQ_STATE_JSON = DEFAULT_DATA_DIR / "lg-thinq" / "latest.json"


def _env_bool(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _env_severity_map(name: str) -> dict[str, str]:
    raw = os.environ.get(name, "")
    parsed: dict[str, str] = {}
    for item in raw.split(","):
        pair = item.strip()
        if not pair or "=" not in pair:
            continue
        key, value = pair.split("=", 1)
        sev = value.strip().lower()
        if sev in {"critical", "warning", "info"}:
            parsed[key.strip().lower()] = sev
    return parsed


def _env_int_list(name: str) -> list[int]:
    values: list[int] = []
    for value in os.environ.get(name, "").split(","):
        try:
            parsed = int(value.strip())
        except ValueError:
            continue
        if parsed > 0:
            values.append(parsed)
    return values


def load_dotenv_style(path: Path) -> None:
    if not path.exists():
        return

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def validate_router_webui_secret_file(path: Path) -> None:
    if not path.exists():
        raise RuntimeError(f"Router Web UI secret file not found: {path}")
    stat_result = path.stat()
    if stat_result.st_uid != 0:
        raise RuntimeError(f"Router Web UI secret file must be owned by root: {path}")
    mode = stat.S_IMODE(stat_result.st_mode)
    if mode != 0o600:
        raise RuntimeError(f"Router Web UI secret file must have mode 600: {path}")


def load_router_webui_secrets(config: AppConfig) -> dict[str, str]:
    if not config.router_webui_enabled:
        return {}
    secret_path = Path(config.router_webui_secret_file)
    validate_router_webui_secret_file(secret_path)
    secrets: dict[str, str] = {}
    for raw_line in secret_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        clean_key = key.strip().upper()
        clean_value = value.strip().strip('"').strip("'")
        if clean_key in {"PI_PROBE_ROUTER_WEBUI_USERNAME", "PI_PROBE_ROUTER_WEBUI_PASSWORD"}:
            secrets[clean_key] = clean_value
    username = secrets.get("PI_PROBE_ROUTER_WEBUI_USERNAME", "").strip()
    password = secrets.get("PI_PROBE_ROUTER_WEBUI_PASSWORD", "").strip()
    if not username or not password:
        raise RuntimeError(
            f"Router Web UI secret file must define PI_PROBE_ROUTER_WEBUI_USERNAME and PI_PROBE_ROUTER_WEBUI_PASSWORD: {secret_path}"
        )
    return {
        "username": username,
        "password": password,
    }


def load_fortigate_secrets(config: AppConfig) -> dict[str, str]:
    if not config.fortigate_enabled:
        return {}
    environment_token = os.environ.get("FORTIGATE_API_TOKEN", "").strip()
    if environment_token:
        return {"api_token": environment_token}
    secret_path = Path(config.fortigate_secret_file)
    validate_router_webui_secret_file(secret_path)
    token = ""
    for raw_line in secret_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key.strip().upper() == "PI_PROBE_FORTIGATE_API_TOKEN":
            token = value.strip().strip('"').strip("'")
            break
    if not token:
        raise RuntimeError(f"FortiGate secret file must define PI_PROBE_FORTIGATE_API_TOKEN: {secret_path}")
    return {"api_token": token}


def load_lg_thinq_secrets(config: AppConfig) -> dict[str, str]:
    """Load the revocable LG ThinQ PAT without exposing it to dashboard JSON."""
    if not config.lg_thinq_enabled:
        return {}
    token = os.environ.get("PI_PROBE_LG_THINQ_PAT", "").strip()
    if token:
        return {"pat": token}
    secret_path = Path(config.lg_thinq_secret_file)
    validate_lg_thinq_secret_file(secret_path)
    for raw_line in secret_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key.strip().upper() == "PI_PROBE_LG_THINQ_PAT":
            token = value.strip().strip('"').strip("'")
            break
    if not token:
        raise RuntimeError(f"LG ThinQ secret file must define PI_PROBE_LG_THINQ_PAT: {secret_path}")
    return {"pat": token}


def validate_lg_thinq_secret_file(path: Path) -> None:
    """Permit the unprivileged ThinQ poller to read only its dedicated PAT."""
    if not path.exists():
        raise RuntimeError(f"LG ThinQ secret file not found: {path}")
    stat_result = path.stat()
    try:
        service_gid = grp.getgrnam("pi-probe-discord").gr_gid
    except KeyError as exc:
        raise RuntimeError("LG ThinQ service group pi-probe-discord does not exist") from exc
    if stat_result.st_uid != 0 or stat_result.st_gid != service_gid:
        raise RuntimeError(f"LG ThinQ secret file must be owned by root:pi-probe-discord: {path}")
    if stat.S_IMODE(stat_result.st_mode) != 0o640:
        raise RuntimeError(f"LG ThinQ secret file must have mode 640: {path}")


def validate_webhook_url(webhook_url: str) -> str:
    parsed = urlparse(webhook_url)
    if parsed.scheme != "https":
        raise RuntimeError("Webhook URL must use https.")
    if parsed.netloc not in {"discord.com", "ptb.discord.com", "canary.discord.com"}:
        raise RuntimeError("Webhook URL must point to an official Discord host.")
    path_parts = [part for part in parsed.path.split("/") if part]
    if len(path_parts) < 3 or path_parts[0] != "api" or path_parts[1] != "webhooks":
        raise RuntimeError("Webhook URL must match Discord webhook format.")
    if any(not part.strip() for part in path_parts[2:4]):
        raise RuntimeError("Webhook URL appears incomplete.")
    return webhook_url


def load_config(base_dir: Path | None = None, require_webhook: bool = True) -> AppConfig:
    root = base_dir or Path(__file__).resolve().parent.parent
    config_file = Path(os.environ.get("CONFIG_FILE", str(DEFAULT_CONFIG_FILE)))
    load_dotenv_style(config_file)
    load_dotenv_style(Path(os.environ.get("PI_PROBE_DISCORD_BOT_ENV_FILE", str(DEFAULT_BOT_CONFIG_FILE))))

    webhook_url = os.environ.get("WEBHOOK_URL") or os.environ.get("DISCORD_WEBHOOK_URL")
    if require_webhook and not webhook_url:
        raise RuntimeError(f"WEBHOOK_URL is not set. Export it or create {config_file}")
    if webhook_url:
        webhook_url = validate_webhook_url(webhook_url)

    return AppConfig(
        webhook_url=webhook_url or "",
        discord_reporting_enabled=_env_bool("PI_PROBE_DISCORD_REPORTING_ENABLED", True),
        discord_report_modes=[
            item.strip().lower()
            for item in os.environ.get(
                "PI_PROBE_DISCORD_REPORT_MODES",
                "full,speedtest-only,update-only,firewall",
            ).split(",")
            if item.strip()
        ],
        config_file=str(config_file),
        log_file=os.environ.get("LOG_FILE", str(DEFAULT_LOG_FILE)),
        chart_file=os.environ.get("CHART_FILE", str(DEFAULT_CHART_PATH)),
        firewall_chart_file=os.environ.get("PI_PROBE_FIREWALL_CHART_FILE", str(DEFAULT_FIREWALL_CHART_PATH)),
        dashboard_style=os.environ.get("PI_PROBE_DASHBOARD_STYLE", "standard").strip().lower() or "standard",
        interactive_dashboard_enabled=_env_bool("PI_PROBE_INTERACTIVE_DASHBOARD_ENABLED", False),
        interactive_dashboard_file=os.environ.get(
            "PI_PROBE_INTERACTIVE_DASHBOARD_FILE",
            str(DEFAULT_INTERACTIVE_DASHBOARD_PATH),
        ),
        interactive_dashboard_host=os.environ.get("PI_PROBE_INTERACTIVE_DASHBOARD_HOST", "127.0.0.1"),
        interactive_dashboard_port=max(1, int(os.environ.get("PI_PROBE_INTERACTIVE_DASHBOARD_PORT", "8088"))),
        interactive_dashboard_tls_enabled=_env_bool("PI_PROBE_INTERACTIVE_DASHBOARD_TLS_ENABLED", False),
        interactive_dashboard_tls_cert_file=os.environ.get(
            "PI_PROBE_INTERACTIVE_DASHBOARD_TLS_CERT_FILE",
            str(DEFAULT_CONFIG_DIR / "dashboard-cert.pem"),
        ),
        interactive_dashboard_tls_key_file=os.environ.get(
            "PI_PROBE_INTERACTIVE_DASHBOARD_TLS_KEY_FILE",
            str(DEFAULT_CONFIG_DIR / "dashboard-key.pem"),
        ),
        interactive_dashboard_api_token=os.environ.get("PI_PROBE_INTERACTIVE_DASHBOARD_API_TOKEN", "").strip(),
        dashboard_refresh_seconds=max(15, int(os.environ.get("PI_PROBE_DASHBOARD_REFRESH_SECONDS", "60"))),
        public_dashboard_url=os.environ.get("PI_PROBE_PUBLIC_DASHBOARD_URL", "").strip(),
        dashboard_link_label=os.environ.get("PI_PROBE_DASHBOARD_LINK_LABEL", "Open Interactive Dashboard").strip()
        or "Open Interactive Dashboard",
        outage_download_mbps=float(os.environ.get("PI_PROBE_OUTAGE_DOWNLOAD_MBPS", "50")),
        degraded_download_mbps=float(os.environ.get("PI_PROBE_DEGRADED_DOWNLOAD_MBPS", "250")),
        high_ping_ms=float(os.environ.get("PI_PROBE_HIGH_PING_MS", "20")),
        failed_test_is_outage=_env_bool("PI_PROBE_FAILED_TEST_IS_OUTAGE", True),
        heatmap_good_mbps=float(os.environ.get("PI_PROBE_HEATMAP_GOOD_MBPS", "320")),
        heatmap_warn_mbps=float(os.environ.get("PI_PROBE_HEATMAP_WARN_MBPS", "250")),
        router_events_csv=os.environ.get("PI_PROBE_ROUTER_EVENTS_CSV", str(DEFAULT_ROUTER_EVENTS_CSV)),
        router_events_json=os.environ.get("PI_PROBE_ROUTER_EVENTS_JSON", str(DEFAULT_ROUTER_EVENTS_JSON)),
        pihole_hourly_csv=os.environ.get("PI_PROBE_PIHOLE_HOURLY_CSV", str(DEFAULT_PIHOLE_HOURLY_CSV)),
        pihole_ftl_db_path=os.environ.get("PI_PROBE_PIHOLE_FTL_DB_PATH", str(DEFAULT_PIHOLE_FTL_DB_PATH)),
        nmap_inventory_xml=os.environ.get("PI_PROBE_NMAP_INVENTORY_XML", str(DEFAULT_NMAP_INVENTORY_XML)),
        nmap_inventory_json=os.environ.get("PI_PROBE_NMAP_INVENTORY_JSON", str(DEFAULT_NMAP_INVENTORY_JSON)),
        nmap_events_json=os.environ.get("PI_PROBE_NMAP_EVENTS_JSON", str(DEFAULT_NMAP_EVENTS_JSON)),
        nmap_overrides_json=os.environ.get("PI_PROBE_NMAP_OVERRIDES_JSON", str(DEFAULT_NMAP_OVERRIDES_JSON)),
        nmap_state_json=os.environ.get("PI_PROBE_NMAP_STATE_JSON", str(DEFAULT_NMAP_STATE_JSON)),
        nmap_targets=os.environ.get("PI_PROBE_NMAP_TARGETS", DEFAULT_NMAP_TARGETS).strip() or DEFAULT_NMAP_TARGETS,
        nmap_arguments=os.environ.get("PI_PROBE_NMAP_ARGUMENTS", DEFAULT_NMAP_ARGUMENTS).strip() or DEFAULT_NMAP_ARGUMENTS,
        nmap_scan_minutes=max(5, int(os.environ.get("PI_PROBE_NMAP_SCAN_MINUTES", "360"))),
        db_path=os.environ.get("DB_PATH", str(DEFAULT_DB_PATH)),
        history_retention_days=int(os.environ.get("HISTORY_RETENTION_DAYS", "365")),
        request_timeout=int(os.environ.get("REQUEST_TIMEOUT", "30")),
        max_text_field_length=int(os.environ.get("MAX_TEXT_FIELD_LENGTH", "1200")),
        speedtest_schedule_minutes=max(30, int(os.environ.get("SPEEDTEST_SCHEDULE_MINUTES", str(DEFAULT_SPEEDTEST_MINUTES)))),
        full_report_schedule=os.environ.get("FULL_REPORT_SCHEDULE", DEFAULT_FULL_REPORT_SCHEDULE),
        firewall_enabled=_env_bool("PI_PROBE_FIREWALL_ENABLED", True),
        firewall_window_hours=max(1, int(os.environ.get("PI_PROBE_FIREWALL_WINDOW_HOURS", "24"))),
        firewall_top_n=max(1, int(os.environ.get("PI_PROBE_FIREWALL_TOP_N", "5"))),
        firewall_noisy_source_threshold=max(1, int(os.environ.get("PI_PROBE_FIREWALL_NOISY_SOURCE_THRESHOLD", "10"))),
        firewall_include_allow=_env_bool("PI_PROBE_FIREWALL_INCLUDE_ALLOW", False),
        firewall_log_paths=[
            item.strip()
            for item in os.environ.get("PI_PROBE_FIREWALL_LOG_PATHS", ",".join(DEFAULT_FIREWALL_LOG_PATHS)).split(",")
            if item.strip()
        ],
        firewall_alert_enabled=_env_bool("PI_PROBE_FIREWALL_ALERT_ENABLED", True),
        firewall_alert_min_blocks=max(1, int(os.environ.get("PI_PROBE_FIREWALL_ALERT_MIN_BLOCKS", "80"))),
        firewall_alert_min_ssh_attempts=max(1, int(os.environ.get("PI_PROBE_FIREWALL_ALERT_MIN_SSH_ATTEMPTS", "20"))),
        firewall_alert_min_noisy_sources=max(1, int(os.environ.get("PI_PROBE_FIREWALL_ALERT_MIN_NOISY_SOURCES", "2"))),
        firewall_alert_cooldown_minutes=max(1, int(os.environ.get("PI_PROBE_FIREWALL_ALERT_COOLDOWN_MINUTES", "60"))),
        firewall_alert_state_file=os.environ.get(
            "PI_PROBE_FIREWALL_ALERT_STATE_FILE",
            str(DEFAULT_DATA_DIR / "firewall_alert_state.json"),
        ),
        router_snmp_enabled=_env_bool("PI_PROBE_ROUTER_SNMP_ENABLED", False),
        router_snmp_log_path=os.environ.get("PI_PROBE_ROUTER_SNMP_LOG_PATH", DEFAULT_ROUTER_SNMP_LOG_PATH),
        router_snmp_state_file=os.environ.get(
            "PI_PROBE_ROUTER_SNMP_STATE_FILE",
            str(DEFAULT_DATA_DIR / "router_snmp_ingest_state.json"),
        ),
        router_snmp_window_hours=max(1, int(os.environ.get("PI_PROBE_ROUTER_SNMP_WINDOW_HOURS", "24"))),
        router_snmp_top_n=max(1, int(os.environ.get("PI_PROBE_ROUTER_SNMP_TOP_N", "5"))),
        router_snmp_listener_enabled=_env_bool("PI_PROBE_ROUTER_SNMP_LISTENER_ENABLED", False),
        router_snmp_bind_host=os.environ.get("PI_PROBE_ROUTER_SNMP_BIND_HOST", "127.0.0.1"),
        router_snmp_bind_port=max(1, int(os.environ.get("PI_PROBE_ROUTER_SNMP_BIND_PORT", "9162"))),
        router_snmp_max_events_per_minute=max(
            1, int(os.environ.get("PI_PROBE_ROUTER_SNMP_MAX_EVENTS_PER_MINUTE", "120"))
        ),
        router_snmp_max_packet_bytes=max(
            256, int(os.environ.get("PI_PROBE_ROUTER_SNMP_MAX_PACKET_BYTES", "4096"))
        ),
        router_snmp_oid_severity_map=_env_severity_map("PI_PROBE_ROUTER_SNMP_OID_SEVERITY_MAP"),
        topology_enabled=_env_bool("PI_PROBE_TOPOLOGY_ENABLED", False),
        topology_nodes_json=os.environ.get("PI_PROBE_TOPOLOGY_NODES_JSON", "").strip(),
        topology_cache_json=os.environ.get("PI_PROBE_TOPOLOGY_CACHE_JSON", str(DEFAULT_TOPOLOGY_CACHE_JSON)),
        topology_refresh_minutes=max(1, int(os.environ.get("PI_PROBE_TOPOLOGY_REFRESH_MINUTES", "30"))),
        topology_snmpwalk_bin=os.environ.get("PI_PROBE_TOPOLOGY_SNMPWALK_BIN", "snmpwalk").strip() or "snmpwalk",
        topology_snmp_timeout_seconds=max(1, int(os.environ.get("PI_PROBE_TOPOLOGY_SNMP_TIMEOUT_SECONDS", "6"))),
        router_webui_enabled=_env_bool("PI_PROBE_ROUTER_WEBUI_ENABLED", False),
        router_webui_url=os.environ.get("PI_PROBE_ROUTER_WEBUI_URL", "http://192.168.1.1").strip() or "http://192.168.1.1",
        router_webui_secret_file=os.environ.get(
            "PI_PROBE_ROUTER_WEBUI_SECRET_FILE",
            str(DEFAULT_ROUTER_WEBUI_SECRET_FILE),
        ),
        router_webui_ca_file=os.environ.get(
            "PI_PROBE_ROUTER_WEBUI_CA_FILE",
            str(DEFAULT_ROUTER_WEBUI_CA_FILE),
        ).strip(),
        keepalive_enabled=_env_bool("PI_PROBE_KEEPALIVE_ENABLED", False),
        keepalive_devices_json=os.environ.get("PI_PROBE_KEEPALIVE_DEVICES_JSON", "[]").strip() or "[]",
        keepalive_state_json=os.environ.get("PI_PROBE_KEEPALIVE_STATE_JSON", str(DEFAULT_KEEPALIVE_STATE_JSON)),
        keepalive_timeout_seconds=max(1, int(os.environ.get("PI_PROBE_KEEPALIVE_TIMEOUT_SECONDS", "2"))),
        smtp_log_enabled=_env_bool("PI_PROBE_SMTP_LOG_ENABLED", False),
        smtp_log_bind_host=os.environ.get("PI_PROBE_SMTP_LOG_BIND_HOST", "127.0.0.1").strip() or "127.0.0.1",
        smtp_log_port=max(1, int(os.environ.get("PI_PROBE_SMTP_LOG_PORT", "25"))),
        smtp_log_directory=os.environ.get("PI_PROBE_SMTP_LOG_DIRECTORY", str(DEFAULT_DATA_DIR / "router-mail")),
        discord_bot_token=os.environ.get("PI_PROBE_DISCORD_BOT_TOKEN", "").strip(),
        discord_report_channel_id=max(0, int(os.environ.get("PI_PROBE_DISCORD_REPORT_CHANNEL_ID", "0"))),
        discord_command_guild_id=max(0, int(os.environ.get("PI_PROBE_DISCORD_COMMAND_GUILD_ID", "0"))),
        discord_allowed_user_ids=_env_int_list("PI_PROBE_DISCORD_ALLOWED_USER_IDS"),
        fortigate_enabled=_env_bool("PI_PROBE_FORTIGATE_ENABLED", False),
        fortigate_url=(os.environ.get("FORTIGATE_BASE_URL") or os.environ.get("PI_PROBE_FORTIGATE_URL", "")).strip().rstrip("/"),
        fortigate_vdom=os.environ.get("PI_PROBE_FORTIGATE_VDOM", "root").strip() or "root",
        fortigate_secret_file=os.environ.get("PI_PROBE_FORTIGATE_SECRET_FILE", str(DEFAULT_FORTIGATE_SECRET_FILE)),
        fortigate_ca_file=os.environ.get("PI_PROBE_FORTIGATE_CA_FILE", "").strip(),
        fortigate_state_json=os.environ.get("PI_PROBE_FORTIGATE_STATE_JSON", str(DEFAULT_FORTIGATE_STATE_JSON)),
        fortigate_timeout_seconds=max(1, int(os.environ.get("PI_PROBE_FORTIGATE_TIMEOUT_SECONDS", "8"))),
        fortigate_tls_verify=_env_bool("FORTIGATE_TLS_VERIFY", _env_bool("PI_PROBE_FORTIGATE_TLS_VERIFY", True)),
        fortigate_syslog_enabled=_env_bool("PI_PROBE_FORTIGATE_SYSLOG_ENABLED", False),
        fortigate_syslog_bind_host=os.environ.get("PI_PROBE_FORTIGATE_SYSLOG_BIND_HOST", "0.0.0.0").strip() or "0.0.0.0",
        fortigate_syslog_port=max(1, int(os.environ.get("PI_PROBE_FORTIGATE_SYSLOG_PORT", "5514"))),
        fortigate_syslog_log_file=os.environ.get("PI_PROBE_FORTIGATE_SYSLOG_LOG_FILE", str(DEFAULT_FORTIGATE_SYSLOG_FILE)).strip() or str(DEFAULT_FORTIGATE_SYSLOG_FILE),
        fortigate_syslog_allowed_sources=[item.strip() for item in os.environ.get("PI_PROBE_FORTIGATE_SYSLOG_ALLOWED_SOURCES", "").split(",") if item.strip()],
        wan_bandwidth_enabled=_env_bool("PI_PROBE_WAN_BANDWIDTH_ENABLED", False),
        wan_bandwidth_interface=os.environ.get("PI_PROBE_WAN_BANDWIDTH_INTERFACE", "wan1").strip() or "wan1",
        wan_bandwidth_state_json=os.environ.get("PI_PROBE_WAN_BANDWIDTH_STATE_JSON", str(DEFAULT_WAN_BANDWIDTH_STATE_JSON)),
        wan_bandwidth_interval_seconds=max(5, int(os.environ.get("PI_PROBE_WAN_BANDWIDTH_INTERVAL_SECONDS", "5"))),
        wan_bandwidth_raw_retention_hours=max(1, int(os.environ.get("PI_PROBE_WAN_BANDWIDTH_RAW_RETENTION_HOURS", "24"))),
        wan_bandwidth_aggregate_retention_days=max(1, int(os.environ.get("PI_PROBE_WAN_BANDWIDTH_AGGREGATE_RETENTION_DAYS", "7"))),
        lg_thinq_enabled=_env_bool("PI_PROBE_LG_THINQ_ENABLED", False),
        lg_thinq_country=os.environ.get("PI_PROBE_LG_THINQ_COUNTRY", "AU").strip().upper() or "AU",
        lg_thinq_region=os.environ.get("PI_PROBE_LG_THINQ_REGION", "kic").strip().lower() or "kic",
        lg_thinq_device_id=os.environ.get("PI_PROBE_LG_THINQ_DEVICE_ID", "").strip(),
        lg_thinq_device_model=os.environ.get("PI_PROBE_LG_THINQ_DEVICE_MODEL", "").strip(),
        lg_thinq_secret_file=os.environ.get("PI_PROBE_LG_THINQ_SECRET_FILE", str(DEFAULT_LG_THINQ_SECRET_FILE)),
        lg_thinq_state_json=os.environ.get("PI_PROBE_LG_THINQ_STATE_JSON", str(DEFAULT_LG_THINQ_STATE_JSON)),
        lg_thinq_timeout_seconds=max(1, int(os.environ.get("PI_PROBE_LG_THINQ_TIMEOUT_SECONDS", "10"))),
    )
