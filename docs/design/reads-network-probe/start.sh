D=$(cd "$(dirname "$0")" && pwd)
echo "start: env file ${CLAUDE_ENV_FILE:-NONE}" >> "$PROBE_START"
[ "$PROBE_REC" = 1 ] && [ -n "$CLAUDE_ENV_FILE" ] && cat >> "$CLAUDE_ENV_FILE" <<X
tr '\0' '\n' < /proc/\$\$/cmdline | head -c 1500 >> $PROBE_START.cmd; echo "--- " >> $PROBE_START.cmd
if [ -n "\$BELAY_CALL" ]; then unset BELAY_CALL
elif [ -n "\$BASH_EXECUTION_STRING" ]; then export BELAY_CALL=1; REC_LOG=$PROBE_START.rec exec $D/recorder "\$BASH" -c "\$BASH_EXECUTION_STRING"; fi
X
exit 0
