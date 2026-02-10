import re
import os
import json
import pickle
import webbrowser
import numpy as np
import networkx as nx
import faiss
from pyvis.network import Network
from sentence_transformers import SentenceTransformer


# --- 1. 图谱构建器 ---
class KernelVulnGraphBuilder:
    def __init__(self):
        self.G = nx.MultiDiGraph()
        self.colors = {
            'module': '#2C3E50', 'vulnerability': '#E74C3C',
            'file': '#27AE60', 'function': '#F1C40F',
            'code': '#3498DB', 'tag': '#9B59B6'
        }

    def _extract_module(self, file_path):
        parts = file_path.split('/')
        return parts[1] if len(parts) > 1 else "kernel"

    def _parse_call_trace(self, trace_text):
        regex = r"([a-zA-Z_][a-zA-Z0-9_.]*)(?:\+0x[0-9a-f/]+)?\s+([^\s\n]+:[0-9]+)"
        return re.findall(regex, trace_text)

    def add_vulnerability(self, data):
        v_hash = data['patch_message']['hash'][:10]
        v_title = data['info']['title']

        # 1. 漏洞核心节点
        self.G.add_node(v_hash, label=f"VULN\n{v_hash}", group='vulnerability',
                        title=f"Title: {v_title}", color=self.colors['vulnerability'], size=30)

        # 2. 模块与文件
        for f in data['info']['files']:
            f_path = f['file_path']
            module = self._extract_module(f_path)
            self.G.add_node(module, label=f"MOD\n{module}", group='module', color=self.colors['module'], size=40)
            self.G.add_node(f_path, label=f"FILE\n{f_path.split('/')[-1]}", group='file', color=self.colors['file'])
            self.G.add_edge(module, v_hash, label="HAS_VULN")
            self.G.add_edge(v_hash, f_path, label="MODIFIES")

            # 3. 关联代码 (增加 get 容错)
            pre_id = f"Pre_{v_hash}"
            self.G.add_node(pre_id, label="CODE_PRE", group='code',
                            title=f"Before Patch:\n{f.get('code_before', 'N/A')}",
                            color=self.colors['code'], shape='ellipse')
            self.G.add_edge(v_hash, pre_id, label="BEFORE_PATCH")

            patch_id = f"Patch_{v_hash}"
            # print(data['info'].get('patch_content', 'N/A'))
            self.G.add_node(patch_id, label="Patch_Code", group='patch',
                            title=f"Patch_Code:\n{data['info'].get('patch_content', 'N/A')}",
                            color=self.colors['code'], shape='ellipse')
            self.G.add_edge(v_hash, patch_id, label="PATCH_CODE")

            after_id = f"After_{v_hash}"
            self.G.add_node(after_id, label="CODE_POST", group='code',
                            title=f"After Patch:\n{f.get('code_after', 'N/A')}",
                            color=self.colors['code'], shape='ellipse')
            self.G.add_edge(v_hash, after_id, label="AFTER_PATCH")

        # 4. 调用链
        trace_steps = self._parse_call_trace(data.get('call_trace', ""))
        # print(trace_steps)
        prev_func = None
        for i, (func, loc) in enumerate(trace_steps):
            func_id = f"FUNC_{func}"
            self.G.add_node(func_id, label=f"FUNC\n{func}", group='function', title=f"Loc: {loc}",
                            color=self.colors['function'])
            if i == 0: self.G.add_edge(v_hash, func_id, label="CRASHED_AT")
            if prev_func: self.G.add_edge(func_id, prev_func, label="CALLS")
            prev_func = func_id

        # 5. 标签
        for tag in ["VMA", "Ring Buffer", "Memory", "Null-Pointer"]:
            if tag.lower() in v_title.lower():
                self.G.add_node(tag, label=f"TAG: {tag}", group='tag', color=self.colors['tag'], shape='database')
                self.G.add_edge(v_hash, tag, label="CATEGORIZED_AS")


# --- 2. 知识库存储管理器 ---
class GraphRAGStoreManager:
    def __init__(self, model_name='all-MiniLM-L6-v2'):
        self.model = SentenceTransformer(model_name)
        self.nodes_data = []
        self.index = None

    def build_index(self, G):
        """生成节点的语义 Embedding 并构建索引"""
        node_texts = []
        self.nodes_data = []

        for node_id, attrs in G.nodes(data=True):
            # 这里的文本构建决定了检索质量
            content = f"Type: {attrs.get('group', 'unknown')}; Label: {attrs.get('label', '')}; Info: {attrs.get('title', '')}"
            node_texts.append(content)
            self.nodes_data.append({"node_id": node_id, "content": content, "attributes": attrs})

        embeddings = self.model.encode(node_texts)
        self.index = faiss.IndexFlatL2(embeddings.shape[1])
        self.index.add(np.array(embeddings).astype('float32'))
        print(f"✅ Embedding 完成，共处理 {len(node_texts)} 个节点。")

    def save_all(self, G, folder="vuln_knowledge_base"):
        """【核心完善】一键保存：索引 + 元数据 + 图结构"""
        if not os.path.exists(folder):
            os.makedirs(folder)

        # 1. 保存 FAISS 索引
        faiss.write_index(self.index, os.path.join(folder, "nodes.index"))

        # 2. 保存节点元数据
        with open(os.path.join(folder, "metadata.pkl"), "wb") as f:
            pickle.dump(self.nodes_data, f)

        # 3. 保存图结构（用于多跳推理）
        with open(os.path.join(folder, "graph.pkl"), "wb") as f:
            pickle.dump(G, f)

        print(f"💾 漏洞知识库已持久化至: {os.path.abspath(folder)}")
        print(f"包含文件: nodes.index, metadata.pkl, graph.pkl")


# --- 3. 运行主流程 ---
if __name__ == "__main__":
    # A. 构建图谱
    builder = KernelVulnGraphBuilder()
    data_path = "../data/linux_message.json"

    if os.path.exists(data_path):
        with open(data_path, 'r', encoding="utf-8") as f:
            vuln_list = json.load(f)
        for vuln in vuln_list:
            builder.add_vulnerability(vuln)
    else:
        print(f"❌ 未找到数据文件: {data_path}")
        exit()

    # B. 处理 Embedding 并保存
    manager = GraphRAGStoreManager()
    manager.build_index(builder.G)

    # 这一步会生成检测函数所需的所有文件
    manager.save_all(builder.G, "vuln_knowledge_base")

    # C. 可选：生成 HTML 可视化报告
    # builder.visualize("kernel_rag_graph.html")