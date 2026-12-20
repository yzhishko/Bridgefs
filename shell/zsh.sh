# Bridgefs shell integration for zsh. Install with:
#   eval "$(bridge shell-init zsh)"
# While $PWD is inside a bridgefs mount, the client's command folders
# come first on PATH, so `ls`, `make`, ... resolve to mount paths and
# reach the router through their stubs. Builtins always run locally.
_bridgefs_path_swap() {
    local prefix
    prefix="$(bridge _inside-mount 2>/dev/null)"
    if [[ -n "$prefix" ]]; then
        if [[ -z "${BRIDGE_ORIG_PATH:-}" ]]; then
            BRIDGE_ORIG_PATH="$PATH"
            export BRIDGE_ORIG_PATH
        fi
        PATH="$prefix:$BRIDGE_ORIG_PATH"
        export BRIDGE_SIDE=client
    elif [[ -n "${BRIDGE_ORIG_PATH:-}" ]]; then
        PATH="$BRIDGE_ORIG_PATH"
        unset BRIDGE_ORIG_PATH
        unset BRIDGE_SIDE
    fi
    export PATH
}
autoload -Uz add-zsh-hook
add-zsh-hook chpwd _bridgefs_path_swap
add-zsh-hook precmd _bridgefs_path_swap
_bridgefs_path_swap
