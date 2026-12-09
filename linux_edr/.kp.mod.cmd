savedcmd_kp.mod := printf '%s\n'   kp.o | awk '!x[$$0]++ { print("./"$$0) }' > kp.mod
