import json
import csv
import os
import asyncio
from gemini_report.gemini_client import initialize_gemini
from gemini_report.gemini_client import analyze_results_with_gemini as spm_gemini
import pandas as pd

# Placeholder for the actual LLM API call (copied from original)
async def call_llm_api(prompt):

    print("--- PROMPT SENT TO LLM (ENGINE 2) ---")
    # print(prompt)
    print(len(prompt))
    print("--------------------------------------")
    # Example response for a logical mismatch
    # This is a new example to better match the requested output format
    client = await initialize_gemini()
    result = await spm_gemini(client, prompt)
    return result

def get_existing_strategies(constraint_file, logical_file):
    """Reads existing strategies from both constraint-based and logical CSV files."""
    strategies = []
    
    # Read constraint-based strategies
    try:
        with open(constraint_file, 'r', encoding='utf-8') as f:
            reader = csv.DictReader(f)
            for row in reader:
                # The strategies are in a JSON string in the 'test_vectors' column
                test_vectors_json = eval(row.get('test_vectors', '{}')[16:-1])
                #print(eval(test_vectors_json[16:-1]))
                #print(test_vectors_json)
                for vector in test_vectors_json:
                    #print(vector)
                    if 'description' in vector:
                        strategies.append(vector['description'])

    except FileNotFoundError:
        print(f"Warning: Constraint strategies file not found at {constraint_file}")
        pass

    # Read previously generated logical strategies
    if os.path.exists(logical_file):
        try:
            with open(logical_file, 'r', encoding='utf-8') as f:
                reader = csv.DictReader(f)
                for row in reader:
                    if 'description' in row:
                        strategies.append(row['description'])
        except Exception as e:
            print(f"Warning: Could not read logical strategies from {logical_file}. Error: {e}")
            pass
    with open('final_strategies.txt','w') as f:
        for i in strategies:
            f.writelines(i+'\n')
    return strategies

async def main():
    """
    Main function to run the enhanced Logic Generator.
    """
    spm_file_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'spm', 'spm_full.json')
    constraint_vectors_csv = 'dns_fuzzing_vectors.csv'
    output_csv_path = 'fuzzing_vectors_logical.csv'

    # 1. Load the complete SPM as a text block
    try:
        with open(spm_file_path, 'r', encoding='utf-8') as f:
            spm_text = f.read()
    except FileNotFoundError:
        print(f"Error: SPM file not found at {spm_file_path}")
        return

    # 2. Load existing strategies to avoid duplication
    print(f"Reading existing strategies from {constraint_vectors_csv} and {output_csv_path}...")
    existing_strategies = get_existing_strategies(constraint_vectors_csv, output_csv_path)
    avoidance_prompt_section = ""
    if existing_strategies:
        formatted_strategies = "\n".join([f"- {s}" for s in existing_strategies])
        avoidance_prompt_section = f'''
Known strategies: To avoid duplication, please do not generate strategies similar to the following descriptions:
---
{formatted_strategies}
---
'''
    
    # 3. Build the comprehensive prompt
    prompt = f'''
You are a 'Logic-Based Reasoning Engine',
Your role is 'DNS Security Expert'.

Input: Your factual basis is the complete DNS SPM:
---
{spm_text}
---
{avoidance_prompt_section}
Task: Based on your expert knowledge and the above SPM, creatively reason and generate a list of logical contradictions in JSON format.
思考**所有**可能的**逻辑矛盾、语义荒谬、状态不一致、资源滥用或跨层/跨字段的冲突**。
The vectors should be designed as part of a DNS query packet. The goal is to create non-standard or malformed queries to test server robustness. 
            
Output Requirements:
1. Strictly adhere to JSON format, do not add any explanatory text outside the JSON code block.
2. The top-level keys of the JSON should be **Logical Contradiction Types, creatively name new contradiction types.
3. The value for each type should be a list of objects, each object containing "description" and "vector" fields.
4. The "description" field should briefly describe the contradiction scenario.
5. The "vector" field must be a string array, where each string is in the format 'set_field("field.name", "value")', describing how to construct this vector.
'''
    
    # 4. Call the LLM Agent
    print("Starting logical vector generation...")
    logical_vectors_json = await call_llm_api(prompt)

    # 5. Save results to CSV
    print(f"\nSaving logical vectors to {output_csv_path}...")
    try:
        with open(output_csv_path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            # Write header
            writer.writerow(['type', 'description', 'vector'])
            
            # Write data
            if logical_vectors_json:
                for contradiction_type, vectors in logical_vectors_json.items():
                    for vector_data in vectors:
                        description = vector_data.get('description', '')
                        # Convert vector list to a single string for CSV cell
                        vector_str = "; ".join(vector_data.get('vector', []))
                        writer.writerow([contradiction_type, description, vector_str])
        print("Done.")
    except Exception as e:
        print(f"Error saving to CSV: {e}")


if __name__ == "__main__":
    asyncio.run(main())