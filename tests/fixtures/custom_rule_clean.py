# Fixture for issue #25: the safe counterpart of custom_rule_vuln.py —
# acme.run() is the approved helper, so ACME001 stays silent.
user_input = input("cmd: ")
result = acme_run(user_input)
print(result)
