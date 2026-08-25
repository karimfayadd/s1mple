# s1mple bash completion
_s1mple() {
    local cur prev
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"
    local opts="-u -l -scope -exclude -exclude-private -resume --resume-file -dry-run -sc -title -td -server -ip -cdn -silent -j -csv -o -oa -auto -fast -ss -crawl -sub -es -ex -cloud -analyze -og -rl -t -timeout -max-time -progress -mc -fc -H -proxy --version -h"
    case "${prev}" in
        -u|-l|-scope|-exclude|-o|-oa|-og|--resume-file|-H|-proxy)
            COMPREPLY=( $(compgen -f -- "${cur}") )
            return 0
            ;;
    esac
    COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
}
complete -F _s1mple s1mple
complete -F _s1mple s1mple.py
