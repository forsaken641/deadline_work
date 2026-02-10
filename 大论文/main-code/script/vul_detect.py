import http.client
import json
import os
import pickle
import faiss
import numpy as np
from sentence_transformers import SentenceTransformer


class LinuxVulnDetector:
    def __init__(self, api_key, kb_folder="vuln_knowledge_base"):
        # 1. 路径设置
        self.api_key = api_key
        self.host = "poloai.top"
        index_path = os.path.join(kb_folder, "nodes.index")
        meta_path = os.path.join(kb_folder, "metadata.pkl")
        graph_path = os.path.join(kb_folder, "graph.pkl")

        # 2. 加载本地知识库 (三件套)
        print("🔍 正在加载本地漏洞知识库...")
        self.index = faiss.read_index(index_path)
        with open(meta_path, "rb") as f:
            self.metadata = pickle.load(f)
        with open(graph_path, "rb") as f:
            self.G = pickle.load(f)

        # 3. 加载 Embedding 模型 (需与构建索引时一致)
        self.embed_model = SentenceTransformer('all-MiniLM-L6-v2')
        print("✅ 知识库加载成功！")

    def _get_full_call_trace(self, v_id):
        """沿着 CALLS 边缘递归获取完整调用链"""
        # 1. 找到崩溃发生的起点函数 (处理 MultiDiGraph 或 DiGraph 的通用写法)
        # 获取与 v_id 相连且边标签为 'CRASHED_AT' 的节点
        start_funcs = []
        if v_id in self.G:
            for neighbor in self.G.neighbors(v_id):
                edge_data = self.G.get_edge_data(v_id, neighbor)
                # MultiDiGraph 返回字典 {0: {...}, 1: {...}}，DiGraph 直接返回属性字典
                if isinstance(edge_data, dict):
                    # 检查是否有任何一条边的 label 是 CRASHED_AT
                    if any(d.get('label') == 'CRASHED_AT' for d in
                           (edge_data.values() if 0 in edge_data else [edge_data])):
                        start_funcs.append(neighbor)

        if not start_funcs:
            return "未知"

        full_trace = []
        current_func = start_funcs[0]
        visited = set()

        # 2. 沿着 CALLS 关系向后追溯
        while current_func and current_func not in visited:
            visited.add(current_func)
            attr = self.G.nodes[current_func]
            full_trace.append(f"{current_func.replace('FUNC_', '')} ({attr.get('title', '无位置')})")

            # --- 修复后的代码：寻找调用当前函数的上级函数 ---
            next_funcs = []
            # 使用 in_edges 查找所有指向 current_func 的边
            for u, v, *extra in self.G.in_edges(current_func, data=True):
                data = extra[-1]  # 无论是否有 key，data 永远是最后一个元素
                if data.get('label') == 'CALLS':
                    next_funcs.append(u)

            current_func = next_funcs[0] if next_funcs else None

        return " -> ".join(full_trace)

    def get_graph_context(self, target_code, top_k=2):
        """增强版检索：提取完整调用链和补丁"""
        query_vec = self.embed_model.encode([target_code])
        _, indices = self.index.search(np.array(query_vec).astype('float32'), top_k)

        final_contexts = []
        for idx in indices[0]:
            hit_id = self.metadata[idx]['node_id']
            # 回溯 VULN ID (例如 Pre_abc -> abc)
            v_id = hit_id.split("_")[1] if "_" in hit_id else hit_id

            if v_id not in self.G: continue

            # 获取基本信息
            v_attr = self.G.nodes[v_id]

            # 提取补丁 (CODE_POST)
            patch_node = [n for n in self.G.neighbors(v_id) if
                             self.G.nodes[n].get('group') == 'code' and "Patch" in n]

            patch_node = self.G.nodes[patch_node[0]].get('title') if patch_node else "无补丁"


            # 提取修复前代码 (CODE_POST)
            vul_code_node = [n for n in self.G.neighbors(v_id) if
                          self.G.nodes[n].get('group') == 'code' and "Pre" in n]
            vul_code_node = self.G.nodes[vul_code_node[0]].get('title', '无代码') if vul_code_node else "无代码"

            # 提取完整调用链 (调用刚才定义的私有方法)
            full_trace = self._get_full_call_trace(v_id)

            block = f"""
            【参考漏洞: {v_id}】
            描述: {v_attr.get('title')}
            完整调用路径: {full_trace}
            漏洞代码:
            {vul_code_node}
            参考修复：
            {patch_node}
            """
            final_contexts.append(block)

        return "\n".join(final_contexts)

    def call_gemini_api(self, prompt):
        """按照参考文档的 http.client 方式调用模型"""
        conn = http.client.HTTPSConnection(self.host)

        # 注意：此处模型名需根据代理商支持的列表填写，通常为 gemini-1.5-pro 或 gemini-2.0-flash
        model_endpoint = "/v1beta/models/gemini-2.5-pro:generateContent"

        payload = json.dumps({
            "contents": [
                {
                    "role": "user",
                    "parts": [{"text": prompt}]
                }
            ]
        })

        headers = {
            'Authorization': f'Bearer {self.api_key}',  # 确保加上 Bearer 前缀，或根据网关要求调整
            'Content-Type': 'application/json'
        }

        conn.request("POST", model_endpoint, payload, headers)
        res = conn.getresponse()
        data = res.read().decode("utf-8")

        # 解析返回的 JSON 结果
        try:
            result_json = json.loads(data)
            return result_json['candidates'][0]['content']['parts'][0]['text']
        except Exception as e:
            return f"❌ 解析模型返回失败: {e}\n原始响应: {data}"

    def detect(self, file_path):
        """执行检测流程"""
        if not os.path.exists(file_path):
            return "文件不存在"

        with open(file_path, 'r', encoding='utf-8') as f:
            target_code = f.read()

        # 1. 检索图谱上下文
        context = self.get_graph_context(target_code)
        # print(context)

        # 2. 构建审计 Prompt
        full_prompt = f"""你是一名 Linux 内核安全专家。请结合提供的【知识图谱背景】审计【目标代码】。

【知识图谱背景】:
{context}

【待审计目标代码】:
{target_code}

请分析：目标代码是否重复了历史漏洞的逻辑缺陷？指出风险点并给出修复建议。"""

        # 3. 调用模型
        return self.call_gemini_api(full_prompt)
        # return None


# --- 执行 ---
if __name__ == "__main__":
    # 使用你从 poloai.top 获取的 sk- 密钥
    API_KEY = "sk-xd9y4CHIuyy0idy72KBzHMG6Xd6i4biWBRClAa26EwQiEjfP"

    detector = LinuxVulnDetector(api_key=API_KEY)

    # 测试检测一个本地内核文件
    report = detector.detect("D:/leak/毕设/大论文/code/linux/kernel/bpf/arena.c")
    print("\n" + "=" * 50 + "\n审计报告：\n" + "=" * 50)
    print(report)