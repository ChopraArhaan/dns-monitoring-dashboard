"""Reproducible, family-split DGA classifier training script.

Exports a safe, SHA-256-verified JSON logistic regression artifact (no pickle).
Usage:
    python api/scripts/train_dga.py
"""

from __future__ import annotations

import hashlib
import json
import math
import random
import string
import sys
from datetime import UTC, datetime
from pathlib import Path

API_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(API_DIR))

from app.detection.dga import FEATURE_NAMES, extract_dga_features  # noqa: E402

BENIGN_WORDS = [
    "google",
    "github",
    "microsoft",
    "cloudflare",
    "wikipedia",
    "amazon",
    "apple",
    "netflix",
    "python",
    "docker",
    "kubernetes",
    "mozilla",
    "ubuntu",
    "debian",
    "spotify",
    "reddit",
    "dropbox",
    "stripe",
    "vercel",
    "render",
    "postgres",
    "elastic",
    "grafana",
    "datadog",
    "sentry",
    "twilio",
    "shopify",
    "wordpress",
    "apache",
    "linux",
    "kernel",
    "nytimes",
    "bbcnews",
    "stanford",
    "harvard",
    "linkedin",
    "youtube",
    "twitter",
    "slack",
    "notion",
    "figma",
    "linear",
    "postman",
    "atlassian",
    "bitbucket",
    "gitlab",
    "npmjs",
    "fastly",
    "akamai",
    "yahoo",
    "bing",
    "azure",
    "digitalocean",
    "linode",
    "vultr",
    "hetzner",
    "mailgun",
    "sendgrid",
    "segment",
    "amplitude",
    "mixpanel",
    "zendesk",
    "intercom",
    "hubspot",
    "salesforce",
    "snowflake",
    "databricks",
    "confluent",
    "hashicorp",
    "terraform",
    "ansible",
    "jenkins",
    "circleci",
    "codecov",
]
BENIGN_TLDS = [".com", ".org", ".net", ".io", ".dev", ".edu"]


def _gen_family_domains(family: str, n: int, rng: random.Random) -> list[str]:
    out: list[str] = []
    for _ in range(n):
        if family == "conficker_like":
            s = "".join(rng.choices(string.ascii_lowercase, k=rng.randint(10, 15)))
            out.append(f"{s}.com")
        elif family == "locky_like":
            s = "".join(rng.choices(string.ascii_lowercase, k=rng.randint(12, 18)))
            out.append(f"{s}.xyz")
        elif family == "cryptolocker_like":
            s = "".join(rng.choices(string.ascii_lowercase, k=rng.randint(13, 17)))
            out.append(f"{s}.net")
        elif family == "bamital_like":
            s = "".join(rng.choices("0123456789abcdef", k=32))
            out.append(f"{s}.info")
        elif family == "alnum_random":
            s = "".join(rng.choices(string.ascii_lowercase + string.digits, k=rng.randint(14, 22)))
            out.append(f"{s}.top")
    return out


def _fit_logreg(
    X: list[list[float]], y: list[int], *, epochs: int = 400, lr: float = 0.2, l2: float = 0.01
) -> tuple[list[float], float, list[float], list[float]]:
    n_samples = len(X)
    n_feat = len(X[0])
    means = [sum(row[j] for row in X) / n_samples for j in range(n_feat)]
    scales = [
        math.sqrt(sum((row[j] - means[j]) ** 2 for row in X) / n_samples) or 1.0
        for j in range(n_feat)
    ]
    Xs = [[(row[j] - means[j]) / scales[j] for j in range(n_feat)] for row in X]

    w = [0.0] * n_feat
    b = 0.0
    for _ in range(epochs):
        gw = [0.0] * n_feat
        gb = 0.0
        for row, yi in zip(Xs, y, strict=True):
            z = b + sum(w[j] * row[j] for j in range(n_feat))
            p = 1.0 / (1.0 + math.exp(-max(-50.0, min(50.0, z))))
            err = p - yi
            gb += err
            for j in range(n_feat):
                gw[j] += err * row[j]
        b -= lr * (gb / n_samples)
        for j in range(n_feat):
            w[j] -= lr * ((gw[j] / n_samples) + l2 * w[j])
    return w, b, means, scales


def _predict_probs(
    X: list[list[float]], w: list[float], b: float, means: list[float], scales: list[float]
) -> list[float]:
    probs: list[float] = []
    for row in X:
        z = b + sum(w[j] * ((row[j] - means[j]) / scales[j]) for j in range(len(w)))
        probs.append(1.0 / (1.0 + math.exp(-max(-50.0, min(50.0, z)))))
    return probs


def _eval_metrics(y_true: list[int], probs: list[float], threshold: float) -> dict[str, float]:
    tp = fp = tn = fn = 0
    for yt, pr in zip(y_true, probs, strict=True):
        yp = 1 if pr >= threshold else 0
        if yt == 1 and yp == 1:
            tp += 1
        elif yt == 0 and yp == 1:
            fp += 1
        elif yt == 0 and yp == 0:
            tn += 1
        else:
            fn += 1
    prec = tp / max(1, tp + fp)
    rec = tp / max(1, tp + fn)
    f1 = (2 * prec * rec) / max(1e-9, prec + rec)
    fpr = fp / max(1, fp + tn)

    # Approximate PR-AUC (trapezoidal over descending scores)
    paired = sorted(zip(probs, y_true, strict=True), key=lambda t: t[0], reverse=True)
    pos_total = max(1, sum(y_true))
    tp_c = fp_c = 0
    prev_r = 0.0
    pr_auc = 0.0
    for _, yt in paired:
        if yt == 1:
            tp_c += 1
        else:
            fp_c += 1
        r = tp_c / pos_total
        p = tp_c / max(1, tp_c + fp_c)
        pr_auc += (r - prev_r) * p
        prev_r = r

    return {
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "pr_auc": round(pr_auc, 4),
        "fpr": round(fpr, 4),
    }


def _to_vec(domain: str) -> list[float]:
    feats = extract_dga_features(domain)
    return [feats[name] for name in FEATURE_NAMES]


def main() -> None:
    seed = 42
    rng = random.Random(seed)  # noqa: S311
    threshold = 0.65
    families = ["conficker_like", "locky_like", "cryptolocker_like", "bamital_like", "alnum_random"]

    benign_all = [f"{w}{rng.choice(BENIGN_TLDS)}" for w in BENIGN_WORDS]
    for w1 in BENIGN_WORDS[:40]:
        benign_all.append(f"api-{w1}.com")
        benign_all.append(f"docs-{w1}.org")
    rng.shuffle(benign_all)

    fam_domains = {fam: _gen_family_domains(fam, 60, rng) for fam in families}

    # Leave-One-Family-Out (LOFO) evaluation
    lofo_results: dict[str, dict[str, float]] = {}
    split_idx = int(len(benign_all) * 0.75)
    b_train, b_test = benign_all[:split_idx], benign_all[split_idx:]
    for held_out in families:
        X_tr = [_to_vec(d) for d in b_train]
        y_tr = [0] * len(b_train)
        for fam in families:
            if fam == held_out:
                continue
            X_tr.extend(_to_vec(d) for d in fam_domains[fam])
            y_tr.extend([1] * len(fam_domains[fam]))

        w, b, means, scales = _fit_logreg(X_tr, y_tr)
        X_te = [_to_vec(d) for d in b_test] + [_to_vec(d) for d in fam_domains[held_out]]
        y_te = [0] * len(b_test) + [1] * len(fam_domains[held_out])
        probs = _predict_probs(X_te, w, b, means, scales)
        lofo_results[held_out] = _eval_metrics(y_te, probs, threshold)

    # Final model trained on all families + benign
    X_all = [_to_vec(d) for d in benign_all]
    y_all = [0] * len(benign_all)
    for fam in families:
        X_all.extend(_to_vec(d) for d in fam_domains[fam])
        y_all.extend([1] * len(fam_domains[fam]))
    w, b, means, scales = _fit_logreg(X_all, y_all)

    # Out-of-family aggregate metrics (mean across LOFO folds)
    avg_metrics = {
        k: round(sum(res[k] for res in lofo_results.values()) / len(lofo_results), 4)
        for k in ("precision", "recall", "f1", "pr_auc", "fpr")
    }

    models_dir = API_DIR / "models"
    models_dir.mkdir(parents=True, exist_ok=True)
    model_path = models_dir / "dga_model.json"
    manifest_path = models_dir / "dga_manifest.json"

    model_payload = {
        "model_type": "logistic_regression_json",
        "version": "1.0.0",
        "seed": seed,
        "feature_names": FEATURE_NAMES,
        "coef": [round(val, 6) for val in w],
        "intercept": round(b, 6),
        "scaler_mean": [round(val, 6) for val in means],
        "scaler_scale": [round(val, 6) for val in scales],
        "threshold": threshold,
        "lofo_metrics": lofo_results,
        "avg_lofo_metrics": avg_metrics,
    }
    model_bytes = json.dumps(model_payload, indent=2).encode("utf-8")
    model_path.write_bytes(model_bytes)
    model_sha = hashlib.sha256(model_bytes).hexdigest()

    manifest = {
        "artifact": "dga_model.json",
        "model_sha256": model_sha,
        "trained_at": datetime.now(UTC).isoformat(),
        "seed": seed,
        "license": "Synthetic / MIT",
        "avg_lofo_metrics": avg_metrics,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print("Trained DGA model:", model_sha)
    print("Average LOFO metrics:", avg_metrics)
    for fam, m in lofo_results.items():
        print(f"  LOFO {fam}: {m}")


if __name__ == "__main__":
    main()
