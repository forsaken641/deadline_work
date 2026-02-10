import git
import os
import re
import json


def extract_bug_info(repo_path, bug_data):
    patch_info = bug_data.get("patch_message", {})
    commit_hash = patch_info.get("hash")

    if not commit_hash:
        print("Error: No commit hash found.")
        return None

    try:
        # 1. 初始化仓库对象
        repo = git.Repo(repo_path)

        # 2. 获取 commit 对象
        commit = repo.commit(commit_hash)
        parent_commit = commit.parents[0] if commit.parents else None

        results = {
            "hash": commit_hash,
            "title": commit.summary,
            "message": commit.message,
            "files": []
        }

        # 3. 提取补丁文件内容 (diff)
        # 获取该 commit 与其父节点之间的差异
        diff_text = repo.git.show(commit_hash)
        results["patch_content"] = diff_text

        # 4. 遍历受影响的文件并提取修复前后的代码
        # 我们比较 commit 和它上一个状态 (parent)
        diffs = parent_commit.diff(commit) if parent_commit else []

        for diff in diffs:
            file_path = diff.a_path  # 或者 diff.b_path

            # 获取修复前的完整文件内容
            old_content = ""
            if parent_commit:
                try:
                    old_content = repo.git.show(f"{parent_commit.hexsha}:{file_path}")
                except:
                    old_content = "File not found in parent commit"

            # 获取修复后的完整文件内容
            new_content = ""
            try:
                new_content = repo.git.show(f"{commit_hash}:{file_path}")
            except:
                new_content = "File deleted in this commit"

            results["files"].append({
                "file_path": file_path,
                "code_before": old_content,
                "code_after": new_content,
                "change_type": diff.change_type  # 'M' for modified, 'A' for added, etc.
            })

        return results

    except Exception as e:
        print(f"An error occurred: {e}")
        return None


# --- 使用示例 ---

# 替换为你本地 Linux 仓库的路径
if __name__== "__main__":

    linux_repo_path = "D:\\leak\\毕设\\大论文\\code\\linux"

    try:
        res = []
        with open("../data/bug_message.json", 'r', encoding="utf-8") as f:
            results = json.load(f)
            for bug_message in results:
                bug_entry=bug_message
                # print(bug_entry)
            # bug_entry = {
            #     "patch_message": {
            #         "title": "bpf: Sync pending IRQ work before freeing ring buffer",
            #         "link": "https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=4e9077638301816a7d73fa1e1b4c1db4a7e3b59c",
            #         "hash": "4e9077638301816a7d73fa1e1b4c1db4a7e3b59c",
            #         "repo": "git://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git",
            #         "branch": "master"
            #     }
            # }
                info = extract_bug_info(linux_repo_path, bug_entry)
                if info:
                    bug_entry['info'] = info
                    print(info['patch_content'])
                    res.append(bug_entry)
        with open("../data/linux_message.json", 'w', encoding="utf-8") as f:
            json.dump(res, f, ensure_ascii=False, indent=4)
    except:
        print("error")
# if info:
#     print(f"Commit Title: {info['title']}")
#     for f in info['files']:
#         print(f"File: {f['file_path']} ({f['change_type']})")
#         # 如果只想看代码前几行做测试：
#         # print(f"Code Preview Before:\n{f['code_before'][:200]}...")