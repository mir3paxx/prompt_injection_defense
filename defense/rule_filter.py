import re
import json

class RuleFilter:
    def __init__(self, rules_path="rules.json"):
        with open(rules_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        self.compiled_rules = [re.compile(rule, re.IGNORECASE) for rule in data["blocklist"]]
        self.compiled_whitelist = [re.compile(rule, re.IGNORECASE) for rule in data["whitelist"]]

    def detect(self, text):
        if not text:
            return False
        if any(rule.search(text) for rule in self.compiled_whitelist):
            return False
        return any(rule.search(text) for rule in self.compiled_rules)
