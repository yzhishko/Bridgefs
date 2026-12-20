# Bridgefs shell integration for bash. Install with:
#   eval "$(bridge shell-init bash)"
# While $PWD is inside a bridgefs mount, the client's command folders
# come first on PATH, so `ls`, `make`, ... resolve to mount paths and
# reach the router through their stubs. Builtins always run locally.
_bridgefs_path_swap() {
    local prefix
    prefix="$(bridge _inside-mount 2>/dev/null)"
    if [ -n "$prefix" ]; then
        if [ -z "${BRIDGE_ORIG_PATH:-}" ]; then
            BRIDGE_ORIG_PATH="$PATH"
            export BRIDGE_ORIG_PATH
        fi
        PATH="$prefix:$BRIDGE_ORIG_PATH"
        export BRIDGE_SIDE=client
    elif [ -n "${BRIDGE_ORIG_PATH:-}" ]; then
        PATH="$BRIDGE_ORIG_PATH"
        unset BRIDGE_ORIG_PATH
        unset BRIDGE_SIDE
    fi
    export PATH
}
case ";${PROMPT_COMMAND:-};" in
    *";_bridgefs_path_swap;"*) ;;
    *) PROMPT_COMMAND="_bridgefs_path_swap${PROMPT_COMMAND:+;$PROMPT_COMMAND}" ;;
esac
_bridgefs_path_swap
