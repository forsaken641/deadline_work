import requests
import json
import time
from bs4 import BeautifulSoup
import re
from lxml import html

from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

def fetch_report_details(report_id):
    session = requests.Session()
    session.headers.update({
        'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36'
    })

    retry = Retry(total=3, backoff_factor=1, status_forcelist=[429, 500, 502, 503, 504])
    session.mount('https://', HTTPAdapter(max_retries=retry))

    url = f"https://syzkaller.appspot.com/"+report_id
    resp = requests.get(url)
    if resp.status_code != 200:
        return None
    # 原始文本需解析，或使用页面 HTML 提取
    # 更推荐：爬取 HTML 页面并用 BeautifulSoup 解析关键字段
    return resp.text


def fetch_report_ids(status='fixed', include_all=False,num='1'):
    """
    获取 syzbot 报告 ID 列表
    :param status: 'fixed' 或 'open'
    :param include_all: 是否包含所有（仅对 fixed 有效）
    """
    base_url = "https://syzkaller.appspot.com/upstream/"
    if status == 'fixed':
        url = base_url + "fixed?json="+num
        if include_all:
            url += "&all=1"
    elif status == 'open':
        url = base_url + "open?json=1"
    else:
        raise ValueError("status must be 'fixed' or 'open'")

    resp = requests.get(url)
    if resp.status_code != 200:
        raise Exception(f"Failed to fetch: {resp.status_code}")

    reports = resp.json()
    return reports  # 包含 id、title、commit 等完整信息

def extract_data(html_content):
    doc = html.fromstring(html_content)

    # 使用 XPath 定位 crash_div
    crash_div_elements = doc.xpath('//*[@id="crash_div"]')
    crash_log=''
    if crash_div_elements:
        crash_div = crash_div_elements[0]
        # 提取 <pre> 中的文本内容
        pre_elements = crash_div.xpath('.//pre')
        if pre_elements:
            crash_log = pre_elements[0].text_content()
            print("=== 漏洞触发路径（完整 Crash Log）===\n")
            # print(crash_log)
        else:
            print("未在 #crash_div 中找到 <pre> 标签")
    else:
        print("未找到 id 为 'crash_div' 的元素")

    return crash_log


if __name__ =="__main__":
    # fixed_reports = fetch_report_ids(status='fixed', include_all=True)['Bugs']
    with open("../data/fixed.json",'r') as f:
        fixed_reports=json.load(f)['Bugs']


    result=[]

    for r in fixed_reports[5250:]:
        #print(r['link'])
        html_content=fetch_report_details(r['link'])
        patch_message=r['fix-commits'][0]
        if 'link' not in patch_message.keys():
            continue
        else:
            print(patch_message)
        try:
            call_trace=extract_data(html_content)
            if not call_trace:
                print(("call_trace empty"))
                continue
        except Exception as e:
            print("extract error")
            time.sleep(10)
            continue

        data={}
        data['patch_message']=patch_message
        data['call_trace']=call_trace

        try:
            with open("../data/bug_message.json", 'r',encoding="utf-8") as f:
                result=json.load(f)
        except:
            result=[]
        if data not in result:
            result.append(data)
        time.sleep(3)
        with open("../data/bug_message.json",'w',encoding="utf-8") as f:
                json.dump(result, f, ensure_ascii=False,indent=4)
