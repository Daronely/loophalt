# Fixture for issue #25 (user-defined custom rules): fires ACME001
# only when a .loophole.json defines it — no built-in rule flags this file.
user_input = input("cmd: ")
acme_exec(user_input)
