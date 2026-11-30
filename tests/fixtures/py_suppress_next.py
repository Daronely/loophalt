# Fixture for issue #144: a `loophole:ignore` comment on the line
# immediately ABOVE a finding suppresses that finding (eslint
# disable-next-line style) — but only the next line, and only the
# listed rule.
import sys

user_input = sys.argv[1]

# loophole:ignore EVAL001
eval(user_input)  # suppressed: EVAL001 on the next line
eval(user_input)  # fires: two lines below the comment, not covered

# loophole:ignore EVAL001
eval(user_input); API_KEY = "sk-live-abcdefgh12345678"  # EVAL001 suppressed, SEC001 still fires
