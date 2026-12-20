# Bridgefs shell integration for fish. Install with:
#   bridge shell-init fish | source
# While $PWD is inside a bridgefs mount, the client's command folders
# come first on PATH, so `ls`, `make`, ... resolve to mount paths and
# reach the router through their stubs. Builtins always run locally.
function _bridgefs_path_swap --on-variable PWD
    set -l prefix (bridge _inside-mount 2>/dev/null)
    if test -n "$prefix"
        if not set -q BRIDGE_ORIG_PATH
            set -gx BRIDGE_ORIG_PATH $PATH
        end
        set -gx PATH $prefix $BRIDGE_ORIG_PATH
        set -gx BRIDGE_SIDE client
    else if set -q BRIDGE_ORIG_PATH
        set -gx PATH $BRIDGE_ORIG_PATH
        set -e BRIDGE_ORIG_PATH
        set -e BRIDGE_SIDE
    end
end
_bridgefs_path_swap
