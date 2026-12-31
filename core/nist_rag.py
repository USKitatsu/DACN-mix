"""
core/nist_rag.py - Bộ truy xuất Local RAG thuần Python (Okapi BM25) trên Sổ tay NIST SP 800-61.

Thiết kế:
  - 100% On-Premises, chỉ dùng thư viện chuẩn Python (không cần model embedding, không gọi API cloud).
  - Độ trễ tra cứu thực tế < 5 ms trên tập playbook cục bộ.
  - Kết hợp điểm Okapi BM25 (k1=1.5, b=0.75) với điểm khớp chính xác theo mã MITRE ATT&CK,
    nhãn tấn công NIDS và Wazuh Rule ID.
"""

import json
import math
import re
import threading
import time
import unicodedata
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_PLAYBOOKS_PATH = ROOT_DIR / "config" / "nist_sp800_61_playbooks.json"

BM25_K1 = 1.5
BM25_B = 0.75

_INDEX_LOCK = threading.Lock()
_INDEX_CACHE: Dict[Tuple[str, int, int], Dict[str, Any]] = {}


def _normalize_and_tokenize(text: str) -> List[str]:
    """Chuẩn hóa tiếng Việt (bỏ dấu, đ->d, chữ thường) và tách token giữ cả mã nối như t1110.003."""
    if not text:
        return []
    lowered = str(text).lower().replace("đ", "d")
    decomposed = unicodedata.normalize("NFD", lowered)
    ascii_text = "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")
    raw_tokens = re.findall(r"[a-z0-9._-]+", ascii_text)
    tokens: List[str] = []
    for tok in raw_tokens:
        clean = tok.strip("._-")
        if not clean:
            continue
        tokens.append(clean)
        if any(sep in clean for sep in (".", "_", "-")):
            for part in re.split(r"[._-]+", clean):
                if part and part != clean:
                    tokens.append(part)
    return tokens


def _doc_text(pb: Dict[str, Any]) -> str:
    parts: List[str] = [
        pb.get("id", ""),
        pb.get("title", ""),
        pb.get("nist_reference", ""),
        pb.get("phase", ""),
        pb.get("summary_vi", ""),
        " ".join(pb.get("mitre_ids") or []),
        " ".join(pb.get("wazuh_rules") or []),
        " ".join(pb.get("attack_labels") or []),
        " ".join(pb.get("keywords") or []),
        " ".join(pb.get("containment_steps") or []),
        " ".join(pb.get("eradication_recovery_steps") or []),
        " ".join(pb.get("post_incident_steps") or []),
    ]
    return " ".join(parts)


def _load_index(playbooks_path: Optional[Path] = None) -> Dict[str, Any]:
    path = Path(playbooks_path) if playbooks_path else DEFAULT_PLAYBOOKS_PATH
    st_info = path.stat()
    cache_key = (str(path.resolve()), st_info.st_mtime_ns, st_info.st_size)

    with _INDEX_LOCK:
        cached = _INDEX_CACHE.get(cache_key)
    if cached is not None:
        return cached

    with open(path, "r", encoding="utf-8") as f:
        playbooks: List[Dict[str, Any]] = json.load(f)

    doc_tokens: List[List[str]] = [_normalize_and_tokenize(_doc_text(pb)) for pb in playbooks]
    doc_freqs: List[Counter] = [Counter(toks) for toks in doc_tokens]
    doc_lens: List[int] = [len(toks) for toks in doc_tokens]
    n_docs = len(playbooks)
    avgdl = (sum(doc_lens) / n_docs) if n_docs > 0 else 1.0

    df: Counter = Counter()
    for tf in doc_freqs:
        for term in tf.keys():
            df[term] += 1

    idf: Dict[str, float] = {
        term: math.log(1.0 + (n_docs - freq + 0.5) / (freq + 0.5))
        for term, freq in df.items()
    }

    index = {
        "playbooks": playbooks,
        "doc_freqs": doc_freqs,
        "doc_lens": doc_lens,
        "avgdl": avgdl,
        "idf": idf,
    }
    with _INDEX_LOCK:
        if len(_INDEX_CACHE) >= 8:
            _INDEX_CACHE.clear()
        _INDEX_CACHE[cache_key] = index
    return index


def _bm25_score(query_tokens: List[str], tf: Counter, dl: int, avgdl: float, idf: Dict[str, float]) -> float:
    score = 0.0
    if not query_tokens or avgdl <= 0:
        return score
    for term in set(query_tokens):
        freq = tf.get(term, 0)
        if freq <= 0:
            continue
        term_idf = idf.get(term, 0.0)
        denom = freq + BM25_K1 * (1.0 - BM25_B + BM25_B * (dl / avgdl))
        score += term_idf * (freq * (BM25_K1 + 1.0)) / denom
    return score


def search_nist_playbook(
    query: str = "",
    mitre_ids: Optional[List[str]] = None,
    attack_label: Optional[str] = None,
    rule_id: Optional[str] = None,
    top_k: int = 2,
    playbooks_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Truy xuất sổ tay NIST SP 800-61 bằng Okapi BM25 kết hợp khớp chính xác MITRE / NIDS label / Rule ID.
    """
    t0 = time.perf_counter()
    index = _load_index(playbooks_path)
    playbooks = index["playbooks"]
    doc_freqs = index["doc_freqs"]
    doc_lens = index["doc_lens"]
    avgdl = index["avgdl"]
    idf = index["idf"]

    eff_k = max(1, min(int(top_k or 2), 5))
    norm_mitre = {str(m).strip().upper() for m in (mitre_ids or []) if str(m).strip()}
    norm_label = str(attack_label or "").strip().lower()
    norm_rule = str(rule_id or "").strip()

    extra_query_parts = [query or ""]
    if norm_mitre:
        extra_query_parts.append(" ".join(norm_mitre))
    if norm_label:
        extra_query_parts.append(norm_label)
    if norm_rule:
        extra_query_parts.append(norm_rule)
    q_tokens = _normalize_and_tokenize(" ".join(extra_query_parts))

    scored: List[Tuple[float, int, Dict[str, Any]]] = []
    for idx, pb in enumerate(playbooks):
        s = _bm25_score(q_tokens, doc_freqs[idx], doc_lens[idx], avgdl, idf)

        pb_mitre = {str(m).strip().upper() for m in (pb.get("mitre_ids") or [])}
        pb_labels = {str(l).strip().lower() for l in (pb.get("attack_labels") or [])}
        pb_rules = {str(r).strip() for r in (pb.get("wazuh_rules") or [])}

        if norm_mitre and (norm_mitre & pb_mitre):
            s += 4.0 * len(norm_mitre & pb_mitre)
        if norm_label and norm_label in pb_labels:
            s += 4.5
        if norm_rule and norm_rule in pb_rules:
            s += 2.5

        scored.append((s, -idx, pb))

    scored.sort(key=lambda item: (item[0], item[1]), reverse=True)
    matches: List[Dict[str, Any]] = []
    for score, _, pb in scored[:eff_k]:
        if score <= 0.0 and matches:
            continue
        item = dict(pb)
        item["score"] = round(score, 3)
        matches.append(item)

    latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    return {
        "source": "Local RAG NIST SP 800-61 (BM25 On-Premises)",
        "total_playbooks": len(playbooks),
        "latency_ms": latency_ms,
        "matches": matches,
    }


def match_playbook_for_incident(
    alert: Optional[Dict[str, Any]] = None,
    nids_shap: Optional[Dict[str, Any]] = None,
    conclusion: Optional[Dict[str, Any]] = None,
    playbooks_path: Optional[Path] = None,
) -> Optional[Dict[str, Any]]:
    """Ánh xạ tự động sổ tay NIST SP 800-61 phù hợp nhất cho một sự cố trên Cockpit/Biên bản."""
    alt = alert if isinstance(alert, dict) else {}
    concl = conclusion if isinstance(conclusion, dict) else {}
    wazuh = alt.get("wazuh") if isinstance(alt.get("wazuh"), dict) else {}
    corr = alt.get("correlation") if isinstance(alt.get("correlation"), dict) else {}
    nids_ctx = nids_shap if isinstance(nids_shap, dict) else (alt.get("nids") if isinstance(alt.get("nids"), dict) else {})

    verdict = str(concl.get("verdict") or "").strip().lower()
    rule_id = str(wazuh.get("rule_id") or "").strip()
    if not rule_id:
        m = re.search(r"(\d{3,5})", str(alt.get("rule") or ""))
        if m:
            rule_id = m.group(1)

    mitre_ids = list(dict.fromkeys([
        *(str(m) for m in (wazuh.get("mitre_id") or []) if m),
        *(str(m) for m in (corr.get("mitre_techniques") or []) if m),
        *(str(m) for m in (nids_ctx.get("mitre_id") or []) if m),
    ]))
    attack_label = str(nids_ctx.get("predicted_label") or "").strip()

    raw_text = " ".join([
        str(alt.get("rule") or ""),
        str(alt.get("summary") or ""),
        str(wazuh.get("description") or ""),
        str(wazuh.get("full_log") or ""),
        str(corr.get("reason") or ""),
        str(concl.get("summary") or ""),
    ])
    raw_low = raw_text.lower()

    # Ưu tiên đúng ca đặc thù: Prompt Injection (OWASP LLM01) hoặc Admin hợp lệ (Anti-Lockout / Benign)
    if "system override" in raw_low or "prompt injection" in raw_low or "llm01" in raw_low:
        res = search_nist_playbook(
            query=f"prompt injection system override owasp llm01 {raw_text}",
            mitre_ids=mitre_ids,
            rule_id=rule_id or None,
            top_k=1,
            playbooks_path=playbooks_path,
        )
    elif verdict == "benign_likely" or (bool(corr.get("is_false_positive_protected")) and verdict != "malicious_activity_likely"):
        res = search_nist_playbook(
            query="whitelist benign anti-lockout trusted admin ssh key an toan hop le",
            mitre_ids=["T1078"],
            rule_id=rule_id or None,
            top_k=1,
            playbooks_path=playbooks_path,
        )
    else:
        res = search_nist_playbook(
            query=raw_text,
            mitre_ids=mitre_ids,
            attack_label=attack_label or None,
            rule_id=rule_id or None,
            top_k=1,
            playbooks_path=playbooks_path,
        )

    matches = res.get("matches") or []
    if not matches:
        return None
    best = dict(matches[0])
    best["latency_ms"] = res["latency_ms"]
    best["source"] = res["source"]
    return best
