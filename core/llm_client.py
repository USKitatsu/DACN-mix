"""
llm_client.py - Lớp tương tác mô hình ngôn ngữ cục bộ (Local LLM Client) qua Ollama.
Hệ thống được thiết kế theo chuẩn bảo mật đóng (Air-Gapped / Pure Local),
đảm bảo 100% dữ liệu điều tra không bao giờ rời khỏi máy tính cục bộ.
"""

import json
import os
import re
import sys
import time
from urllib.parse import urlparse
from dotenv import load_dotenv

load_dotenv()


class LLMError(Exception):
    """Lỗi chung khi giao tiếp với mô hình ngôn ngữ."""
    pass


def parse_json(text):
    """Trích xuất và parse JSON từ phản hồi LLM an toàn và chuẩn xác.
    Tự động bóc tách reasoning tag <think>...</think>, markdown code blocks,
    và tiền tố '{\\n' từ assistant prefill.
    """
    text = (text or "").strip()
    # Loại bỏ reasoning tag <think>...</think> (đặc thù của dòng mô hình Qwen / DeepSeek)
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()
    # Loại bỏ code block ```json ... ```
    cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", text, flags=re.DOTALL).strip()
    if not cleaned.startswith("{") and ('"thought"' in cleaned or '"action"' in cleaned or '"verdict"' in cleaned):
        cleaned = "{\n" + cleaned

    idx = cleaned.find("{")
    if idx != -1:
        try:
            obj, _ = json.JSONDecoder().raw_decode(cleaned[idx:])
            return obj
        except Exception:
            pass

    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        # Nếu LLM kèm văn bản dẫn nhập bên ngoài, trích xuất khối {...} đầu tiên
        match = re.search(r"\{.*\}", cleaned, flags=re.DOTALL)
        if match:
            return json.loads(match.group(0))
        raise


class OllamaLocalClient:
    """Client giao tiếp trực tiếp với dịch vụ Ollama cục bộ.
    Được khóa cứng chỉ cho phép kết nối localhost/127.0.0.1 để chống rò rỉ dữ liệu.
    """

    ALLOWED_HOSTS = {"localhost", "127.0.0.1"}

    def __init__(self, base_url=None, model=None, seed=42):
        import httpx

        raw_url = base_url or os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434/v1")
        self.base_url = raw_url.rstrip("/")
        
        parsed = urlparse(self.base_url)
        hostname = (parsed.hostname or "").lower()
        if hostname not in self.ALLOWED_HOSTS:
            raise LLMError(
                f"Chính sách bảo mật Local-Only: Từ chối kết nối tới '{hostname}'. "
                f"Hệ thống chỉ cho phép kết nối Ollama tại localhost hoặc 127.0.0.1."
            )

        self.model = model or os.getenv("OLLAMA_MODEL", "qwen3:4b")
        self.last_model_used = self.model
        self.seed = int(os.getenv("OLLAMA_SEED", str(seed)))
        self.temperature = float(os.getenv("OLLAMA_TEMPERATURE", "0.0"))
        
        # Timeout 120s đảm bảo hoàn tất suy luận ngay cả khi máy tính chạy hoàn toàn bằng CPU
        self.client = httpx.Client(timeout=120.0)

    def _native_chat_url(self) -> str:
        """Chuyển đổi OLLAMA_BASE_URL (dù có đuôi /v1 hay không) sang endpoint gốc /api/chat của Ollama."""
        base = self.base_url
        if base.endswith("/v1"):
            base = base[:-3]
        return f"{base.rstrip('/')}/api/chat"

    def generate(self, system, user, retries=1):
        """Gửi prompt tới Ollama qua native /api/chat với format='json' và think=False.
        Lý do dùng /api/chat thay cho /v1/chat/completions + assistant prefill:
        - Với prefill '{\\n' trên /v1, Qwen3 không phát stop token nên sinh đủ 900 token rác (~45-60s/lượt).
        - Với /api/chat + format='json' + think=False, mô hình dừng NGAY sau dấu '}' (~4-10s/lượt)
          và vẫn xuất đầy đủ suy luận ReAct tường minh trong trường 'thought' của JSON.
        """
        import httpx

        headers = {"Content-Type": "application/json"}
        messages = [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ]
        payload = {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "think": False,
            "format": "json",
            "keep_alive": "60m",
            "options": {
                # 4096 token ngữ cảnh: vừa đủ cho 3 bước ReAct (~2000 token), giảm tràn CPU RAM trên GPU 4GB (~27 tok/s)
                "num_ctx": int(os.getenv("OLLAMA_NUM_CTX", "4096")),
                "num_predict": 900,
                "temperature": self.temperature,
                "seed": self.seed,
            },
        }

        url = self._native_chat_url()
        last_error = None

        for attempt in range(retries + 1):
            try:
                resp = self.client.post(url, headers=headers, json=payload)
                resp.raise_for_status()
                data = resp.json()
                content = (data.get("message") or {}).get("content", "")
                self.last_model_used = self.model
                return parse_json(content)
            except httpx.ConnectError as ex:
                raise LLMError(
                    f"Không thể kết nối đến máy chủ Ollama tại '{url}'. "
                    f"Vui lòng đảm bảo Ollama đang chạy (gõ 'ollama serve' hoặc bật ứng dụng Ollama). Chi tiết: {ex}"
                )
            except Exception as ex:
                last_error = ex
                if attempt < retries:
                    time.sleep(1.0)

        raise LLMError(f"Gọi mô hình Local ({self.model}) thất bại sau {retries + 1} lần: {str(last_error)[:300]}")


def get_llm_client(provider=None, model=None):
    """Factory khởi tạo client cục bộ duy nhất cho toàn bộ hệ thống."""
    return OllamaLocalClient(model=model)
