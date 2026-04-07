import os
import json
import random
from datetime import datetime, timedelta, timezone

import numpy as np
import pandas as pd


INTERNAL_COLUMNS = [
    "timestamp",
    "src_ip",
    "dst_ip",
    "rule_id",
    "rule_level",
    "rule_group",
    "agent_name",
    "failed_attempts",
    "bytes_sent",
    "process_name",
    "user_name",
    "country",
    "hour_of_day",
    "is_after_hours",
    "prev_alerts_24h",
    "threat_score",
    "label",
]


def _data_paths():
    # Returns relevant dataset/model paths for this project.
    base_dir = os.path.dirname(os.path.abspath(__file__))
    data_dir = os.path.join(base_dir, "data")
    dataset_path = os.path.join(base_dir, "banking_soc_dataset.csv")
    external_cicids_path = os.path.join(data_dir, "CICIDS2017.csv")
    external_nsl_path = os.path.join(data_dir, "NSL-KDD.csv")
    return {
        "base_dir": base_dir,
        "data_dir": data_dir,
        "dataset_path": dataset_path,
        "external_cicids_path": external_cicids_path,
        "external_nsl_path": external_nsl_path,
    }


def _seed_everything(seed):
    # Seeds random number generators for reproducible dataset generation.
    random.seed(seed)
    np.random.seed(seed)


def _random_ipv4():
    # Generates a public-ish random IPv4 address for synthetic alerts.
    return ".".join(str(random.randint(1, 254)) for _ in range(4))


def _iso_timestamp(dt):
    # Converts a datetime to an ISO-8601 string compatible with pandas.
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def _country_code_pool():
    # Returns a controlled set of 2-letter country codes used by the generator.
    return [
        "CN",
        "RU",
        "KP",
        "IR",
        "US",
        "GB",
        "DE",
        "FR",
        "IN",
        "PK",
        "BR",
        "CA",
        "AU",
        "ZA",
        "JP",
        "KR",
        "ES",
        "NG",
        "IT",
        "SE",
        "CH",
        "TR",
        "PL",
        "NL",
        "BE",
        "MX",
        "ID",
        "PH",
        "SG",
        "MY",
        "SA",
        "AE",
        "EG",
    ]


def _hour_and_after_hours(rng):
    # Returns a synthetic hour_of_day and is_after_hours flag.
    hour = int(rng.integers(0, 24))
    is_after = bool(hour >= 20 or hour <= 5)
    return hour, is_after


def _rule_group_spec():
    # Returns per rule_group synthetic distributions used for threat scoring.
    return {
        "brute_force": {"label_bias": (0.12, 0.52, 0.36), "failed_range": (10, 120), "bytes_range": (1_000, 80_000)},
        "privilege_escalation": {"label_bias": (0.10, 0.46, 0.44), "failed_range": (5, 60), "bytes_range": (2_000, 120_000)},
        "data_exfiltration": {"label_bias": (0.04, 0.30, 0.66), "failed_range": (0, 25), "bytes_range": (20_000, 750_000)},
        "lateral_movement": {"label_bias": (0.08, 0.52, 0.40), "failed_range": (3, 50), "bytes_range": (2_000, 180_000)},
        "reconnaissance": {"label_bias": (0.20, 0.58, 0.22), "failed_range": (0, 45), "bytes_range": (500, 25_000)},
    }


def _agent_pool():
    # Returns synthetic detection agents seen by a banking SOC.
    return ["SIEM", "NIDS", "UEBA", "EDR", "WAF", "AUTH_GATEWAY", "THREAT_HUNT"]


def _process_pool():
    # Returns plausible Linux/Windows process names for alerts.
    return [
        "bash",
        "zsh",
        "python",
        "curl",
        "wget",
        "sshd",
        "powershell",
        "cmd.exe",
        "java",
        "node",
        "tomcat",
        "mysqld",
        "postgres",
        "redis-server",
        "nginx",
        "apache2",
    ]


def _user_pool():
    # Returns synthetic user/service account names for alerts.
    return [
        "svc_payments",
        "svc_ledger",
        "svc_analytics",
        "mfa_enforcer",
        "root",
        "banking_app",
        "data_pipeline",
        "admin",
        "security_ops",
        "customer_support",
        "analyst_tier1",
        "analyst_tier2",
    ]


def _rule_level_for_group(group, label, rng):
    # Generates rule_level (severity tier) correlated with group/label.
    base = {
        "brute_force": 2,
        "privilege_escalation": 3,
        "data_exfiltration": 4,
        "lateral_movement": 3,
        "reconnaissance": 2,
    }.get(group, 2)
    bump = {0: -1, 1: 0, 2: 2}[label]
    jitter = int(rng.integers(-1, 2))
    return int(max(1, min(5, base + bump + jitter)))


def _assign_label_and_score(rule_group, failed_attempts, bytes_sent, is_after_hours, prev_alerts_24h, rng):
    # Converts behavioral features into a discrete label and calibrated threat_score.
    spec = _rule_group_spec()[rule_group]

    # Base score contributions (0..100-ish before scaling).
    score = 0.0
    score += min(40.0, failed_attempts * 0.35)
    score += min(55.0, np.log10(max(1, bytes_sent)) * 10.0)
    score += 8.0 if is_after_hours else 0.0
    score += min(15.0, prev_alerts_24h * 1.2)

    # Group adjustment pushes threat_score according to typical maliciousness.
    group_adj = {
        "brute_force": 0.0,
        "privilege_escalation": 8.0,
        "data_exfiltration": 16.0,
        "lateral_movement": 10.0,
        "reconnaissance": -2.0,
    }.get(rule_group, 0.0)
    score += group_adj
    score += float(rng.normal(0, 6))
    score = float(max(0.0, min(100.0, score)))

    # Convert score to label using calibrated thresholds.
    # Benign: [0..30), Suspicious: [30..70), Malicious: [70..100]
    if score < 30:
        label = 0
    elif score < 70:
        label = 1
    else:
        label = 2

    # Keep label distribution somewhat consistent per rule_group.
    # If label deviates, optionally nudge it probabilistically.
    p_benign, p_susp, p_mal = spec["label_bias"]
    probs = np.array([p_benign, p_susp, p_mal], dtype=float)
    probs = probs / probs.sum()
    picked = int(rng.choice([0, 1, 2], p=probs))
    if rng.random() < 0.18:
        label = picked
        score = float(max(0.0, min(100.0, score + (rng.uniform(-8, 8) + (label - 1) * 10.0))))

    # Ensure threat_score aligns with label.
    if label == 0:
        score = float(min(score, rng.uniform(18, 38)))
    elif label == 1:
        score = float(max(min(score, rng.uniform(58, 80)), rng.uniform(28, 60)))
    else:
        score = float(max(score, rng.uniform(65, 98)))

    threat_score = int(max(0, min(100, round(score))))
    return threat_score, label


def _generate_synthetic_alerts(n_rows, seed=42):
    # Generates a synthetic internal dataset of banking SOC alerts.
    _seed_everything(seed)
    rng = np.random.default_rng(seed)

    groups = list(_rule_group_spec().keys())
    group_weights = np.array([0.24, 0.20, 0.22, 0.18, 0.16], dtype=float)
    group_weights = group_weights / group_weights.sum()

    agents = _agent_pool()
    processes = _process_pool()
    users = _user_pool()
    countries = _country_code_pool()

    now = datetime.now(timezone.utc)
    rows = []
    for i in range(n_rows):
        group = str(rng.choice(groups, p=group_weights))
        spec = _rule_group_spec()[group]
        failed_lo, failed_hi = spec["failed_range"]
        bytes_lo, bytes_hi = spec["bytes_range"]

        failed_attempts = int(rng.integers(failed_lo, failed_hi + 1))
        bytes_sent = int(rng.integers(bytes_lo, bytes_hi + 1))

        agent_name = str(rng.choice(agents))
        process_name = str(rng.choice(processes))
        user_name = str(rng.choice(users))

        country = str(rng.choice(countries))
        hour_of_day, is_after_hours = _hour_and_after_hours(rng)

        # prev_alerts_24h is a small integer correlated with threat likelihood.
        prev_alerts_24h = int(max(0, rng.poisson(lam=1.2) + (1 if is_after_hours else 0)))

        threat_score, label = _assign_label_and_score(
            group,
            failed_attempts=failed_attempts,
            bytes_sent=bytes_sent,
            is_after_hours=is_after_hours,
            prev_alerts_24h=prev_alerts_24h,
            rng=rng,
        )

        rule_level = _rule_level_for_group(group, label, rng)
        rule_id = int(rng.integers(1000, 9999))

        # Sample timestamps in the last 72 hours with more weight near present.
        minutes_back = int(rng.exponential(scale=8 * 60) % (72 * 60))
        ts = now - timedelta(minutes=minutes_back)

        # Force hour_of_day to match timestamp so charts look consistent.
        ts_hour = int(ts.hour)
        hour_of_day = ts_hour
        is_after_hours = bool(hour_of_day >= 20 or hour_of_day <= 5)

        rows.append(
            {
                "timestamp": _iso_timestamp(ts),
                "src_ip": _random_ipv4(),
                "dst_ip": _random_ipv4(),
                "rule_id": rule_id,
                "rule_level": rule_level,
                "rule_group": group,
                "agent_name": agent_name,
                "failed_attempts": failed_attempts,
                "bytes_sent": bytes_sent,
                "process_name": process_name,
                "user_name": user_name,
                "country": country,
                "hour_of_day": hour_of_day,
                "is_after_hours": int(is_after_hours),
                "prev_alerts_24h": prev_alerts_24h,
                "threat_score": threat_score,
                "label": label,
            }
        )

    df = pd.DataFrame(rows, columns=INTERNAL_COLUMNS)
    return df


def _normalize_external_df_to_schema(df, source_name, seed=123):
    # Normalizes an external dataset dataframe into the internal SOC schema (vectorized + fast).
    rng = np.random.default_rng(seed)
    df = df.copy()

    colmap = {c.lower().strip().replace(" ", "_"): c for c in df.columns}

    def pick_col(possible):
        # Picks the first matching external column name from a list.
        for p in possible:
            key = p.lower().strip().replace(" ", "_")
            if key in colmap:
                return colmap[key]
        return None

    ts_col = pick_col(["timestamp", "time", "datetime", "date"])
    src_ip_col = pick_col(["src_ip", "src ip", "source_ip", "src"])
    dst_ip_col = pick_col(["dst_ip", "dst ip", "dest_ip", "dst"])
    label_col = pick_col(["label", "attack", "class", "result"])
    src_bytes_col = pick_col(["src_bytes", "source_bytes", "bytes_sent", "src_bytes_std"])
    dst_bytes_col = pick_col(["dst_bytes", "destination_bytes", "bytes_received"])
    rule_level_col = pick_col(["rule_level", "level", "severity"])

    n = int(len(df))
    processes = _process_pool()
    users = _user_pool()
    agents = _agent_pool()
    countries = _country_code_pool()

    # Timestamps
    if ts_col is not None:
        ts_parsed = pd.to_datetime(df[ts_col], errors="coerce", utc=True)
        # Ensure we always have a Series to use .dt accessors.
        ts = pd.Series(ts_parsed)
        missing = ts.isna()
        if missing.any():
            fallback = pd.Timestamp.now(tz="UTC") - pd.to_timedelta(rng.integers(0, 72 * 60, size=int(missing.sum())), unit="m")
            ts.loc[missing] = fallback
    else:
        ts = pd.Series(pd.Timestamp.now(tz="UTC") - pd.to_timedelta(rng.integers(0, 72 * 60, size=n), unit="m"))

    hour_of_day = pd.to_datetime(ts, errors="coerce", utc=True).dt.hour.fillna(0).astype(int)
    is_after_hours = ((hour_of_day >= 20) | (hour_of_day <= 5)).astype(int)

    # IPs (use if present; else generate)
    if src_ip_col is not None:
        src_ip = df[src_ip_col].astype(str).fillna("0.0.0.0")
    else:
        src_ip = pd.Series([_random_ipv4() for _ in range(n)])
    if dst_ip_col is not None:
        dst_ip = df[dst_ip_col].astype(str).fillna("0.0.0.0")
    else:
        dst_ip = pd.Series([_random_ipv4() for _ in range(n)])

    # Labels: try numeric first, else map from text.
    if label_col is not None:
        lab_raw = df[label_col]
        lab_num = pd.to_numeric(lab_raw, errors="coerce")
        lab_text = lab_raw.astype(str).fillna("").str.lower()
        # Map strings to bins if numeric missing.
        mapped = pd.Series(np.where(lab_text.str.contains(r"normal|benign|good"), 0, np.where(lab_text.str.contains(r"dos|probe|scan|brut|exploit|r2l|u2r|attack"), 1, 1)))
        # Randomly promote some attacks to malicious.
        promote_mask = (mapped == 1) & (rng.random(n) < 0.35)
        mapped.loc[promote_mask] = 2
        lab_final = lab_num.fillna(mapped).astype(int)
        lab_final = lab_final.clip(0, 2)
    else:
        lab_final = pd.Series(rng.choice([0, 1, 2], size=n, p=[0.6, 0.3, 0.1])).astype(int)

    # Rule group from label strings
    if label_col is not None:
        s = df[label_col].astype(str).fillna("").str.lower()
        rule_group = pd.Series(np.full(n, "reconnaissance", dtype=object))
        rule_group.loc[s.str.contains(r"brut|ssh|ftp|password|guess")] = "brute_force"
        rule_group.loc[s.str.contains(r"priv|root|sudo|escal")] = "privilege_escalation"
        rule_group.loc[s.str.contains(r"exfil|data|leak|upload|download")] = "data_exfiltration"
        rule_group.loc[s.str.contains(r"lateral|pivot|movement|service")] = "lateral_movement"
        rule_group.loc[s.str.contains(r"scan|recon|probe|port")] = "reconnaissance"
    else:
        rule_group = pd.Series(rng.choice(list(_rule_group_spec().keys()), size=n)).astype(str)

    # Bytes and failed_attempts
    src_bytes = pd.to_numeric(df[src_bytes_col], errors="coerce").fillna(0) if src_bytes_col is not None else pd.Series(np.zeros(n))
    dst_bytes = pd.to_numeric(df[dst_bytes_col], errors="coerce").fillna(0) if dst_bytes_col is not None else pd.Series(np.zeros(n))
    bytes_sent = (src_bytes + dst_bytes).clip(lower=0).astype(int)
    failed_attempts = np.maximum(0, (rng.poisson(lam=2.0, size=n) + (bytes_sent // 10000))).astype(int)
    prev_alerts_24h = np.maximum(0, (rng.poisson(lam=1.0, size=n) + is_after_hours)).astype(int)

    # Rule level
    if rule_level_col is not None:
        rule_level = pd.to_numeric(df[rule_level_col], errors="coerce").fillna(rng.integers(1, 6, size=n)).astype(int)
    else:
        rule_level = pd.Series(rng.integers(1, 6, size=n)).astype(int)
    rule_level = rule_level.clip(1, 5)

    # Calibrate threat_score (vectorized) and align to label bins.
    base_score = 10.0 + (failed_attempts * 0.25) + (np.log10(np.maximum(1, bytes_sent)) * 9.0) + (12.0 * is_after_hours)
    base_score = base_score + (lab_final * 22.0) + rng.normal(0, 6, size=n)
    threat_score = np.clip(np.round(base_score), 0, 100).astype(int)
    benign_mask = lab_final == 0
    susp_mask = lab_final == 1
    mal_mask = lab_final == 2
    if benign_mask.any():
        threat_score[benign_mask] = np.minimum(threat_score[benign_mask], rng.uniform(18, 38, size=int(benign_mask.sum())).round().astype(int))
    if susp_mask.any():
        lo = rng.uniform(28, 60, size=int(susp_mask.sum()))
        hi = rng.uniform(80, 95, size=int(susp_mask.sum()))
        threat_score[susp_mask] = np.maximum(np.minimum(threat_score[susp_mask], hi.round().astype(int)), lo.round().astype(int))
    if mal_mask.any():
        threat_score[mal_mask] = np.maximum(threat_score[mal_mask], rng.uniform(65, 98, size=int(mal_mask.sum())).round().astype(int))

    out_df = pd.DataFrame(
        {
            "timestamp": ts.astype(str),
            "src_ip": src_ip.astype(str),
            "dst_ip": dst_ip.astype(str),
            "rule_id": rng.integers(1000, 9999, size=n).astype(int),
            "rule_level": rule_level.astype(int),
            "rule_group": rule_group.astype(str),
            "agent_name": pd.Series(rng.choice(agents, size=n)).astype(str),
            "failed_attempts": failed_attempts.astype(int),
            "bytes_sent": bytes_sent.astype(int),
            "process_name": pd.Series(rng.choice(processes, size=n)).astype(str),
            "user_name": pd.Series(rng.choice(users, size=n)).astype(str),
            "country": pd.Series(rng.choice(countries, size=n)).astype(str),
            "hour_of_day": hour_of_day.astype(int),
            "is_after_hours": is_after_hours.astype(int),
            "prev_alerts_24h": prev_alerts_24h.astype(int),
            "threat_score": pd.Series(threat_score).astype(int),
            "label": lab_final.astype(int),
        },
        columns=INTERNAL_COLUMNS,
    )
    out_df["timestamp"] = pd.to_datetime(out_df["timestamp"], errors="coerce", utc=True).fillna(pd.Timestamp.now(tz="UTC")).astype(str)
    return out_df


def _load_external_datasets(data_paths):
    # Loads and normalizes external datasets if present.
    external_dfs = []
    external_rows = 0
    max_rows_per_file = int(os.environ.get("CYBERSENTINEL_MAX_ROWS_PER_EXTERNAL", "25000"))

    data_dir = data_paths["data_dir"]
    csv_paths = []
    try:
        for name in os.listdir(data_dir):
            if str(name).lower().endswith(".csv"):
                csv_paths.append(os.path.join(data_dir, name))
    except Exception:
        csv_paths = []

    # Prioritize known dataset names but load everything dropped into /data.
    preferred = []
    for p in csv_paths:
        base = os.path.basename(p).lower()
        if base in ["cicids2017.csv", "nsl-kdd.csv"]:
            preferred.append(p)
    others = [p for p in csv_paths if p not in preferred]
    ordered = preferred + others

    for path in ordered:
        try:
            try:
                df = pd.read_csv(path, nrows=max_rows_per_file, low_memory=False, encoding="utf-8-sig")
            except Exception:
                df = pd.read_csv(path, nrows=max_rows_per_file, low_memory=False, encoding="latin-1")
            if len(df) == 0:
                continue
            seed = abs(hash(os.path.basename(path))) % (2**32)
            normalized = _normalize_external_df_to_schema(df, source_name=os.path.basename(path), seed=seed)
            external_dfs.append(normalized)
            external_rows += len(normalized)
        except Exception as e:
            # We intentionally keep external loading non-fatal.
            print(f"Error loading external dataset {path}: {e}")

    if external_dfs:
        ext_df = pd.concat(external_dfs, ignore_index=True)
    else:
        ext_df = pd.DataFrame(columns=INTERNAL_COLUMNS)

    return ext_df, external_rows


def ensure_dataset_generated(n_rows_internal=15000, seed=42):
    # Creates/merges datasets and exports banking_soc_dataset.csv on demand.
    paths = _data_paths()
    dataset_path = paths["dataset_path"]

    internal_df = _generate_synthetic_alerts(n_rows_internal, seed=seed)
    external_df = pd.DataFrame(columns=INTERNAL_COLUMNS)
    external_rows = 0

    # Load any CSV dropped into /ai_engine/data (auto-detect CICIDS/NSL-KDD + generic CSV).
    external_df, external_rows = _load_external_datasets(paths)
    found_external = external_rows > 0
    if not found_external:
        print("Warning: No external dataset files found in /ai_engine/data; using internal dataset only.")

    total = len(internal_df) + len(external_df)
    if not external_df.empty:
        merged = pd.concat([internal_df, external_df], ignore_index=True)
    else:
        merged = internal_df

    merged = merged.copy()
    merged = merged[INTERNAL_COLUMNS]
    merged["timestamp"] = pd.to_datetime(merged["timestamp"], errors="coerce", utc=True).fillna(pd.Timestamp.now(tz="UTC")).astype(str)

    merged.to_csv(dataset_path, index=False)

    if found_external:
        print(f"Internal: {len(internal_df)} rows | External: {len(external_df)} rows | Total: {total} rows")
    else:
        print(f"Internal: {len(internal_df)} rows | External: 0 rows | Total: {total} rows")

    return merged


def main():
    # Entry point to generate the merged banking SOC dataset.
    ensure_dataset_generated()


if __name__ == "__main__":
    main()

