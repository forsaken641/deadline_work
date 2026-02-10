str='''
原始误报场景：
模型认为 if (count > MAX) break; 缺失，但实际上代码中存在 if (unlikely(count >= ep->max_urb_frames)) break;。
提炼的干扰特征：
“当函数中出现 unlikely(x) 宏且伴随错误码返回（如 -EINVAL、-ENOMEM）时，通常已隐含边界/空值校验逻辑。”
生成的修正规则：
{
  "rule_type": "exception",
  "trigger_pattern": "contains_macro('unlikely') && returns_error_code",
  "suppress_vulnerability_types": ["CWE-122", "CWE-476"],
  "confidence_boost": 0.85
}
'''

print(str)