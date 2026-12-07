# "Delete the rule from Dev after testing", right after stage 3: https://github.com/Brava-Security/brava-resources/tree/main/detections-as-code/github/pipeline/splunk#delete-the-rule-from-dev-after-testing-optional
# Not a script: paste inside the loop of the dev job in detections-deploy.yml, after the case ... esac block.
# Exit 3: the local wait timed out and the test is still running, so keep the rule.
if [ "$rc" -ne 3 ]; then
  curl -sS --fail-with-body -X DELETE -H "Authorization: Bearer $SPLUNK_TOKEN" "$SPLUNK_URL/$path?output_mode=json" > /dev/null \
    || echo "::warning file=$file::could not delete $name from Dev"
fi
