
import asyncio
import json
import csv
import os
from re import A
import time
from google import genai
from google.genai import types
import sys
import pandas as pd

project_root = os.path.dirname(os.path.abspath(__file__))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

#logger = get_logger(__name__)
GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "")


async def initialize_gemini():
    """Initializes the Gemini API client."""
    """初始化 Gemini API 客户端。"""
    api_key = os.environ.get("GEMINI_API_KEY", "")
    if not api_key:
        raise RuntimeError("Please set the GEMINI_API_KEY environment variable.")
    client = genai.Client(api_key=api_key).aio
    return client

async def analyze_results_with_gemini(client, prompt: str) -> list[dict]:

    # 构建prompt
    # search_results_json = json.dumps(merged_search_results, ensure_ascii=False, indent=2)

    # prompt = 

    model_name = os.environ.get("GEMINI_MODEL", "gemini-2.5-pro")

    try:
        response = await client.models.generate_content(
            model=model_name,
            contents=prompt,
            config=types.GenerateContentConfig(
                response_mime_type="application/json",
                #temperature=0.5,
                # thinking_config=types.ThinkingConfig(thinking_budget=0)
            ),
        )
        
        text_response = response.text.strip()
        if text_response.startswith("```json") and text_response.endswith("```"):
            text_response = text_response[7:-3].strip()
        elif text_response.startswith("```") and text_response.endswith("```"):
            text_response = text_response[3:-3].strip()

        return json.loads(text_response)
    except Exception as e:
        print(f"使用Gemini分析时出错,prompt长度{len(prompt)}: {e}")
        print(f"Response: {response.text if 'response' in locals() else 'N/A'}")
        return None
