"""Fast inference engine and exact TreeSHAP explainer for RT-IoT2022 E2."""

from __future__ import annotations

import json
import math
import pathlib
import time
from typing import Any

import joblib
import numpy as np
import pandas as pd
import xgboost as xgb

ROOT_DIR = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_MODEL_DIR = pathlib.Path(__file__).resolve().parent / "models" / "rt_iot2022"
BENIGN_SOURCES = {"MQTT_Publish", "Thing_Speak", "Wipro_bulb"}

FEATURE_VI_HINTS = {
    "id.orig_p": "cổng nguồn",
    "id.resp_p": "cổng đích",
    "service": "loại dịch vụ",
    "flow_duration": "thời lượng luồng",
    "flow_iat.min": "khoảng cách gói nhỏ nhất",
    "flow_iat.avg": "khoảng cách gói trung bình",
    "flow_iat.max": "khoảng cách gói lớn nhất",
    "flow_iat.tot": "tổng thời gian giữa các gói",
    "fwd_iat.max": "giãn cách chiều đi lớn nhất",
    "active.min": "thời gian hoạt động ngắn nhất",
    "active.avg": "thời gian hoạt động trung bình",
    "active.max": "thời gian hoạt động dài nhất",
    "active.tot": "tổng thời gian hoạt động",
    "fwd_last_window_size": "cửa sổ TCP cuối chiều đi",
    "fwd_init_window_size": "cửa sổ TCP đầu chiều đi",
    "fwd_pkts_payload.min": "payload nhỏ nhất chiều đi",
    "fwd_pkts_payload.max": "payload lớn nhất chiều đi",
    "fwd_pkts_payload.avg": "payload trung bình chiều đi",
    "fwd_pkts_payload.tot": "tổng payload chiều đi",
    "bwd_pkts_tot": "tổng số gói chiều về",
    "fwd_data_pkts_tot": "số gói mang dữ liệu chiều đi",
    "fwd_header_size_min": "header nhỏ nhất chiều đi",
    "fwd_header_size_max": "header lớn nhất chiều đi",
    "fwd_header_size_tot": "tổng header chiều đi",
    "bwd_header_size_tot": "tổng header chiều về",
    "flow_SYN_flag_count": "số cờ SYN",
    "fwd_pkts_per_sec": "tốc độ gói chiều đi",
    "bwd_pkts_per_sec": "tốc độ gói chiều về",
    "flow_pkts_per_sec": "tổng tốc độ gói/giây",
    "payload_bytes_per_second": "tốc độ byte payload/giây",
}


def _build_runtime_config_from_bundle(model_dir: pathlib.Path) -> dict[str, Any]:
    bundle = joblib.load(model_dir / "preprocessor_bundle.joblib")
    schema = json.loads((model_dir / "preprocessing_schema.json").read_text(encoding="utf-8"))
    lmap = json.loads((model_dir / "label_mapping.json").read_text(encoding="utf-8"))

    e2_set = set(schema["e2_selected_originals"])
    e2_orig_in_order: list[str] = []
    e2_enc_indices: list[int] = []
    e2_enc_names: list[str] = []
    e2_enc_orig: list[str] = []
    for i, (ename, orig) in enumerate(zip(bundle["encoded_names"], bundle["encoded_to_original"])):
        if orig in e2_set:
            e2_enc_indices.append(i)
            e2_enc_names.append(ename)
            e2_enc_orig.append(orig)
            if orig not in e2_orig_in_order:
                e2_orig_in_order.append(orig)

    numeric_features = [f for f in e2_orig_in_order if f not in bundle["categorical"]]
    svc_idx = bundle["categorical"].index("service")
    service_categories = [str(v) for v in bundle["encoder"].categories_[svc_idx]]
    medians = {f: float(bundle["medians"][f]) for f in numeric_features}
    all_medians = {str(k): float(v) for k, v in bundle["medians"].items()}

    cfg = {
        "dataset": "RT-IoT2022",
        "model_branch": "E2",
        "class_names": lmap["class_names"],
        "label_to_int": lmap["label_to_int"],
        "candidate_features": bundle["candidate_features"],
        "e2_orig_features": e2_orig_in_order,
        "numeric_features": numeric_features,
        "service_categories": service_categories,
        "medians": medians,
        "all_medians": all_medians,
        "encoded_names": e2_enc_names,
        "encoded_to_original": e2_enc_orig,
        "full_encoded_indices": e2_enc_indices,
    }
    (model_dir / "e2_runtime_config.json").write_text(
        json.dumps(cfg, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return cfg


class RTInferenceEngine:
    """Vectorized preprocessor (<1ms), E2.ubj predictor, and exact TreeSHAP explainer."""

    def __init__(self, model_dir: pathlib.Path | str = DEFAULT_MODEL_DIR, n_jobs: int = 4) -> None:
        self.model_dir = pathlib.Path(model_dir)
        self.model_path = self.model_dir / "E2.ubj"
        if not self.model_path.exists():
            raise FileNotFoundError(f"Khong tim thay tep mo hinh: {self.model_path}")

        cfg_path = self.model_dir / "e2_runtime_config.json"
        if cfg_path.exists():
            self.config = json.loads(cfg_path.read_text(encoding="utf-8"))
        else:
            self.config = _build_runtime_config_from_bundle(self.model_dir)

        self.class_names: list[str] = list(self.config["class_names"])
        self.n_classes = len(self.class_names)
        self.numeric_features: list[str] = list(self.config["numeric_features"])
        self.service_categories: list[str] = list(self.config["service_categories"])
        self.e2_orig_features: list[str] = list(self.config["e2_orig_features"])
        self.candidate_features: list[str] = list(self.config["candidate_features"])
        self.encoded_names: list[str] = list(self.config["encoded_names"])
        self.encoded_to_original: list[str] = list(self.config["encoded_to_original"])

        self.n_numeric = len(self.numeric_features)
        self.n_service = len(self.service_categories)
        self.n_encoded = len(self.encoded_names)

        if self.encoded_names[: self.n_numeric] != self.numeric_features:
            raise ValueError("Cau hinh cot so khong khop voi thu tu ma hoa E2.")
        if self.encoded_names[self.n_numeric :] != [f"service_{c}" for c in self.service_categories]:
            raise ValueError("Cau hinh cot one-hot service khong khop voi E2.")

        self.numeric_medians_f64 = np.array(
            [float(self.config["medians"][f]) for f in self.numeric_features],
            dtype=np.float64,
        )
        self.numeric_median_pairs = tuple(
            (fname, float(self.config["medians"][fname])) for fname in self.numeric_features
        )
        self.service_index: dict[str, int] = {
            cat: self.n_numeric + idx for idx, cat in enumerate(self.service_categories)
        }

        self.booster = xgb.Booster({"nthread": n_jobs, "device": "cpu"})
        self.booster.load_model(self.model_path)
        self.booster.set_param({"nthread": n_jobs, "device": "cpu"})
        self.model = self.booster
        self.model_size_bytes = self.model_path.stat().st_size

        # Warm up XGBoost once so runtime timings reflect steady state.
        zero_dm = xgb.DMatrix(np.zeros((1, self.n_encoded), dtype=np.float32))
        self.booster.predict(zero_dm)

    def _parse_numeric_scalar(self, raw_val: Any, col_name: str, median_val: float) -> tuple[float, bool]:
        if raw_val is None or isinstance(raw_val, bool):
            if raw_val is None:
                return median_val, True
            raise ValueError(f"Cot '{col_name}' nhan gia tri boolean khong hop le.")
        if isinstance(raw_val, (int, float, np.number)):
            fval = float(raw_val)
        elif isinstance(raw_val, str):
            s = raw_val.strip()
            if s == "" or s.lower() in {"na", "nan", "null", "none"}:
                return median_val, True
            try:
                fval = float(s)
            except ValueError as exc:
                raise ValueError(f"Cot '{col_name}' co gia tri khong phai so: '{raw_val}'.") from exc
        else:
            raise ValueError(f"Cot '{col_name}' co kieu du lieu khong hop le: {type(raw_val).__name__}.")

        if math.isinf(fval):
            raise ValueError(f"Phat hien gia tri vo cuc (Inf) trong cot '{col_name}'.")
        if math.isnan(fval):
            return median_val, True
        return fval, False

    def transform_dict(self, row: dict[str, Any]) -> tuple[np.ndarray, int]:
        """Convert one dict of raw RT features into a (1, 49) float32 C-contiguous array."""
        missing = [f for f in self.e2_orig_features if f not in row]
        if missing:
            raise ValueError(f"Thieu {len(missing)} cot bat buoc cua E2: {missing[:5]}")

        out = np.zeros((1, self.n_encoded), dtype=np.float32)
        n_imputed = 0
        for j, (fname, med) in enumerate(self.numeric_median_pairs):
            val, was_missing = self._parse_numeric_scalar(row.get(fname), fname, med)
            if was_missing:
                n_imputed += 1
            out[0, j] = val

        svc_raw = row.get("service", "-")
        if svc_raw is None or (isinstance(svc_raw, (float, np.floating)) and math.isnan(float(svc_raw))):
            svc_key = "__MISSING__"
        else:
            svc_key = str(svc_raw)
            if svc_key == "" or svc_key.lower() == "nan":
                svc_key = "__MISSING__"

        col_idx = self.service_index.get(svc_key)
        if col_idx is not None:
            out[0, col_idx] = 1.0
        return np.ascontiguousarray(out, dtype=np.float32), n_imputed

    def transform_frame(self, df: pd.DataFrame) -> tuple[np.ndarray, dict[str, Any]]:
        """Validate schema strictly and vector-transform a DataFrame into (N, 49) float32."""
        if df is None or len(df) == 0:
            raise ValueError("Tep CSV khong co dong du lieu nao.")

        cols = set(df.columns)
        missing = [f for f in self.e2_orig_features if f not in cols]
        if missing:
            raise ValueError(
                f"CSV sai cau truc RT-IoT2022 E2: thieu {len(missing)} cot bat buoc ({', '.join(missing[:6])})."
            )

        schema_mode = "full_rt_83" if all(c in cols for c in self.candidate_features) else "e2_40"

        try:
            num_df = df[self.numeric_features].apply(pd.to_numeric, errors="raise").astype(np.float64)
        except Exception as exc:
            raise ValueError(f"Co cot dac trung so khong the ep kieu so hop le: {exc}") from exc

        num_arr = num_df.to_numpy(dtype=np.float64, copy=True)
        if np.isinf(num_arr).any():
            raise ValueError("Phat hien gia tri vo cuc (Inf) trong du lieu so.")

        nan_mask = np.isnan(num_arr)
        n_imputed = int(nan_mask.sum())
        if n_imputed:
            num_arr[nan_mask] = np.broadcast_to(self.numeric_medians_f64, num_arr.shape)[nan_mask]
        num_f32 = num_arr.astype(np.float32)

        svc_vals = df["service"].fillna("__MISSING__").astype(str).tolist()
        cat_f32 = np.zeros((len(df), self.n_service), dtype=np.float32)
        unknown_services = set()
        for i, sv in enumerate(svc_vals):
            pos = self.service_index.get(sv)
            if pos is not None:
                cat_f32[i, pos - self.n_numeric] = 1.0
            else:
                unknown_services.add(sv)

        out = np.ascontiguousarray(np.concatenate([num_f32, cat_f32], axis=1), dtype=np.float32)

        true_labels: list[str] | None = None
        if "Research_label" in cols:
            true_labels = df["Research_label"].fillna("").astype(str).tolist()
        elif "Attack_type" in cols:
            atk = df["Attack_type"].fillna("").astype(str)
            true_labels = ["Benign" if v in BENIGN_SOURCES else v for v in atk]

        meta = {
            "n_rows": len(df),
            "schema_mode": schema_mode,
            "n_imputed": n_imputed,
            "unknown_services": sorted(unknown_services),
            "true_labels": true_labels,
        }
        return out, meta

    def predict_one(self, row: dict[str, Any]) -> dict[str, Any]:
        """Predict one raw flow row (with separate preprocess and XGBoost timings)."""
        t0 = time.perf_counter_ns()
        x_enc, n_imputed = self.transform_dict(row)
        t1 = time.perf_counter_ns()
        probs = self.booster.predict(xgb.DMatrix(x_enc))[0]
        t2 = time.perf_counter_ns()

        pred_idx = int(np.argmax(probs))
        pred_label = self.class_names[pred_idx]
        prob_dict = {cname: float(probs[i]) for i, cname in enumerate(self.class_names)}
        raw_snapshot = {f: row.get(f) for f in self.e2_orig_features}
        return {
            "predicted_idx": pred_idx,
            "predicted_label": pred_label,
            "is_attack": pred_label != "Benign",
            "confidence": float(probs[pred_idx]),
            "probabilities": prob_dict,
            "preprocess_ms": (t1 - t0) / 1e6,
            "predict_ms": (t2 - t1) / 1e6,
            "total_ms": (t2 - t0) / 1e6,
            "n_imputed": n_imputed,
            "encoded_row": x_enc,
            "raw_row": raw_snapshot,
        }

    def predict_batch(self, df: pd.DataFrame) -> dict[str, Any]:
        """Validate, preprocess, and predict a DataFrame batch."""
        t0 = time.perf_counter_ns()
        X_enc, meta = self.transform_frame(df)
        t1 = time.perf_counter_ns()
        probs_mat = np.asarray(self.booster.predict(xgb.DMatrix(X_enc)), dtype=np.float64)
        t2 = time.perf_counter_ns()

        pred_indices = np.argmax(probs_mat, axis=1)
        return {
            "X_enc": X_enc,
            "probs_mat": probs_mat,
            "pred_indices": pred_indices,
            "preprocess_ms": (t1 - t0) / 1e6,
            "predict_ms": (t2 - t1) / 1e6,
            "meta": meta,
        }

    def explain_encoded(
        self,
        x_enc: np.ndarray,
        raw_row: dict[str, Any],
        target_class_idx: int | None = None,
        top_k: int = 12,
    ) -> dict[str, Any]:
        """Compute exact TreeSHAP on raw margin and aggregate one-hot service back to 40 originals."""
        x_2d = np.ascontiguousarray(x_enc.reshape(1, self.n_encoded), dtype=np.float32)
        t0 = time.perf_counter_ns()
        dmat = xgb.DMatrix(x_2d)
        contribs = np.asarray(
            self.booster.predict(dmat, pred_contribs=True, approx_contribs=False, strict_shape=True),
            dtype=np.float64,
        )
        raw_margin_all = np.asarray(
            self.booster.predict(dmat, output_margin=True, strict_shape=True),
            dtype=np.float64,
        )
        probs = np.asarray(self.booster.predict(dmat), dtype=np.float64)[0]
        shap_ms = (time.perf_counter_ns() - t0) / 1e6

        if target_class_idx is None:
            target_class_idx = int(np.argmax(probs))

        phi_row = contribs[0, target_class_idx, :-1]  # shape (49,)
        base_value = float(contribs[0, target_class_idx, -1])
        raw_margin = float(raw_margin_all[0, target_class_idx])

        # First 39 entries correspond 1-1 to numeric_features; last 10 entries belong to "service"
        signed_40: list[tuple[str, float]] = [
            (fname, float(phi_row[j])) for j, fname in enumerate(self.numeric_features)
        ]
        service_phi = float(phi_row[self.n_numeric :].sum())
        signed_40.append(("service", service_phi))

        sum_phi = sum(v for _, v in signed_40)
        additivity_error = abs(base_value + sum_phi - raw_margin)

        signed_40_sorted = sorted(signed_40, key=lambda kv: (-abs(kv[1]), kv[0]))
        top_items = []
        for fname, sval in signed_40_sorted[:top_k]:
            rv = raw_row.get(fname)
            if isinstance(rv, float):
                rv_disp = round(rv, 6) if not math.isnan(rv) else None
            else:
                rv_disp = rv
            top_items.append(
                {
                    "feature": fname,
                    "hint_vi": FEATURE_VI_HINTS.get(fname, fname),
                    "raw_value": rv_disp,
                    "shap_value": float(sval),
                    "direction": "tang" if sval >= 0 else "giam",
                }
            )

        pred_name = self.class_names[target_class_idx]
        top3 = top_items[:3]
        drivers_txt = ", ".join(
            f"{it['feature']}={it['raw_value']} ({it['shap_value']:+.3f})" for it in top3
        )
        summary_vi = (
            f"Mô hình dự đoán {pred_name} (raw margin {raw_margin:+.3f} từ nền {base_value:+.3f}); "
            f"3 đặc trưng tác động mạnh nhất: {drivers_txt}."
        )

        return {
            "target_class": pred_name,
            "target_class_idx": target_class_idx,
            "base_value": base_value,
            "raw_margin": raw_margin,
            "additivity_error": float(additivity_error),
            "shap_ms": float(shap_ms),
            "top_contributions": top_items,
            "summary_vi": summary_vi,
            "note": "Giá trị SHAP tính bằng exact TreeSHAP trên thang raw margin (không phải % xác suất hay quan hệ nhân quả).",
        }
