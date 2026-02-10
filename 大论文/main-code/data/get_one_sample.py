import json

with open("./linux_message.json", 'r', encoding="utf-8") as f:
    results = json.load(f)
    print(results[0]['info']['files'][0].keys())