# "Delete the rule from Dev after testing", right after stage 3: https://github.com/Brava-Security/brava-resources/tree/main/detections-as-code/github/pipeline/sentinelone
# Not a script: paste inside the second loop of the dev job in detections-deploy.yml, after the case ... esac block.
# Exit 3: the rule is still activating or the local wait timed out and the test is still running, so keep the rule.
if [ "$rc" -ne 3 ]; then
  s1 DELETE "$rules_api" -d "$(jq -nc --arg id "$rule_id" '{filter: {ids: [$id]}}')" > /dev/null \
    || echo "::warning file=$file::could not delete $name from Dev"
fi
