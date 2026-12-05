# Newcomer recording for the landing page and docs overview: starts with the
# launcher already drawn on homelab, opens its sessions, attaches so the agent
# owns the full terminal, sends a prompt, and detaches with Ctrl+\ while the
# session keeps running. Run by scripts/screenshots.sh against the offline demo.
wait "homelab" 10s
send "\x1b[B"
sleep 250ms
send "\x1b[B"
sleep 400ms
record start
sleep 1100ms
send "\r"
sleep 1500ms
send "\r"
sleep 2800ms
type "run the tests again and fix what fails" 55ms
sleep 1000ms
send "\r"
sleep 2200ms
send "\x1c"
sleep 1800ms
record save docs/images/landing-attach.svg docs/images/landing-attach.cast 2000ms
