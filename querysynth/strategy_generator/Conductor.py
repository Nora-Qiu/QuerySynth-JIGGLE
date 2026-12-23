import json
import os
import asyncio
from tqdm import tqdm
from gemini_report.gemini_client import initialize_gemini
from gemini_report.gemini_client import analyze_results_with_gemini as spm_gemini
import pandas as pd
OUTPUT_JSON_FILE = "fuzzing_vectors_constraint.csv"

class Conductor:
    """
    一个自动化的协调器, 用于从DNS协议模型(SPM)生成测试向量。
    它会遍历SPM, 为每个字段生成提示, 调用外部LLM客户端,
    并将最终结果聚合成一个结构化的JSON文件。
    """
    def __init__(self, spm_file_path):
        if not os.path.exists(spm_file_path):
            raise FileNotFoundError(f"SPM file not found at: {spm_file_path}")
        self.spm_file_path = spm_file_path
        self.spm_data = self._load_spm()
        self.field_tasks = []

    def _load_spm(self):
        with open(self.spm_file_path, 'r', encoding='utf-8') as f:
            return json.load(f)

    def _prepare_field_tasks(self, node, path):
        """
        Recursively traverse the SPM (supporting both English and Chinese schemas)
        and collect all field tasks with constraints/rules.
        """
        if isinstance(node, dict):
            field_name_key = None
            if 'field_name' in node:
                field_name_key = 'field_name'
            elif '字段名称' in node:
                field_name_key = '字段名称'

            if field_name_key:
                rules = (
                    node.get('constraints_and_rules')
                    or node.get('所有约束与处理规则')
                    or node.get('约束与处理规则')
                )
                if rules:
                    field_name_str = node[field_name_key]
                    if ',' in field_name_str:
                        for name in [n.strip() for n in field_name_str.split(',')]:
                            node_copy = node.copy()
                            node_copy[field_name_key] = name
                            self.field_tasks.append({"node": node_copy, "path": path})
                    else:
                        self.field_tasks.append({"node": node, "path": path})

            for rdata_key in ('RDATA_structure', 'RDATA_结构'):
                if rdata_key in node:
                    self._prepare_field_tasks(node[rdata_key], path + [rdata_key])

            skip_keys = {
                'field_name', 'constraints_and_rules', 'RDATA_structure',
                '字段名称', '所有约束与处理规则', '约束与处理规则', 'RDATA_结构',
            }
            for key, value in node.items():
                if key not in skip_keys:
                    self._prepare_field_tasks(value, path + [key])

        elif isinstance(node, list):
            for item in node:
                self._prepare_field_tasks(item, path)

    def _generate_prompt(self, field_object, context):
        field_name = field_object.get('field_name') or field_object.get('字段名称', '')
        raw_rules = (
            field_object.get('constraints_and_rules')
            or field_object.get('所有约束与处理规则')
            or field_object.get('约束与处理规则')
            or []
        )
        rules = []
        if isinstance(raw_rules, str):
            rules.append(raw_rules)
        elif isinstance(raw_rules, list):
            for r in raw_rules:
                if isinstance(r, dict) and 'rule' in r:
                    rules.append(r['rule'])
                else:
                    rules.append(str(r))

        details = {
            "Defining RFC": field_object.get("defined_in_rfc") or field_object.get("定义RFC"),
            "Length": field_object.get("length") or field_object.get("长度"),
            "Data Type": field_object.get("data_type") or field_object.get("数据类型"),
        }
        formatted_details = "\n".join([f"- {k}: {v}" for k, v in details.items() if v])
        formatted_rules = "\n".join([f"- {r}" for r in rules])

        return (
            f"Analyze the following rules and details for the DNS protocol field '{field_name}' within the context of '{context}'.\n"
            "Your task is to generate a comprehensive list of test vectors for DNS fuzzing. "
            "The test vectors should be designed as part of a DNS query packet and must *directly violate* ONLY the provided rules, considering the field's technical details. "
            "The goal is to create non-standard or malformed queries to test server robustness.\n"
            "Do not consider any other rules or context.\n\n"
            f"Context: {context}\n"
            f"Field: {field_name}\n\n"
            f"Field Details:\n{formatted_details}\n\n"
            f"Rules to Violate:\n{formatted_rules}\n\n"
            "Your output MUST be a single JSON object, with no additional text or explanations outside of it.\n"
            "The root of the object must be a key named \"test_vectors\" which contains a list of test vector objects.\n"
            "Each object in the list must have the following keys:\n"
            "- \"description\": A brief, one-sentence summary of the test case.\n"
            "- \"violated_rule\": A concise summary of the specific rule being violated.\n"
            "- \"vector\": must be a string array, where each string is in the format 'set_field(field.name, value)', describing how to construct this vector.\n"
            "- \"type_of_violation\": A category for the violation (e.g., 'Header Flag', 'Field Value', 'Section Content', 'Encoding', 'Length').\n\n"
            "Generate a comprehensive but concise list. Avoid overly long descriptions."
        )

    async def run(self):
        """
        执行整个流程: 准备任务, 依次调用LLM API, 并将结果写入文件。
        """
        print("Step 1: Preparing field tasks from SPM...")
        root_node = self.spm_data.get("DNS_Protocol_Fields", {})
        self._prepare_field_tasks(root_node, ["DNS_Protocol_Fields"])
        print(f"Found {len(self.field_tasks)} fields with rules to process.")

        if not self.field_tasks:
            print("No fields found to process. Exiting.")
            return

        print("\nStep 2: Processing all fields by calling external LLM client...")
        final_results = []
        
        for task in tqdm(self.field_tasks, desc="Processing fields"):
            node = task["node"]
            path = task["path"]
            context = ' -> '.join(path)
            field_name = node.get('field_name') or node.get('字段名称', '')
            
            prompt = self._generate_prompt(node, context)
            result = {
                "字段位置": context + ' -> ' + field_name,
                "field_details": {
                    "Defining RFC": node.get("defined_in_rfc") or node.get("定义RFC"),
                    "Length": node.get("length") or node.get("长度"),
                    "Data Type": node.get("data_type") or node.get("数据类型")
                },
                'prompt': prompt,
                # "test_vectors": llm_response["test_vectors"]
            }
            final_results.append(result)
        
        semaphore = asyncio.Semaphore(30)
        async def process_(client, data):
            async with semaphore:
                batch_results = await spm_gemini(client,data['prompt'])
                data['test_vectors'] = batch_results
                return data
        client = await initialize_gemini()
        tasks = [process_(client, data) for data in final_results]
        final_results = await asyncio.gather(*tasks, return_exceptions=True)

        print(f"\nStep 3: Writing {len(final_results)} results to {OUTPUT_JSON_FILE}...")
        # with open(OUTPUT_JSON_FILE, 'w', encoding='utf-8') as f:
        #     json.dump(final_results, f, ensure_ascii=False, indent=2)
        pd.DataFrame(final_results).to_csv(OUTPUT_JSON_FILE, index=False, encoding='utf-8')
        print("\nDone.")

async def main():
    spm_file = os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "..", "spm", "spm_full.json"
    )
    conductor = Conductor(spm_file)
    await conductor.run()


if __name__ == "__main__":
    asyncio.run(main())
