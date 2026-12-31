#!/usr/bin/env bash
# List the Ready nodes of an EKS cluster with the IMDS options of their EC2 instance. Read-only.
#
# Usage: check-hop-limit.sh [KUBECONFIG]
# The AWS credentials must be those of the account of the cluster (AWS_PROFILE...).
# Exit code: 0 if every node has a hop limit of 1 and requires IMDSv2, 1 if not, 2 if the check failed.
set -euo pipefail
trap 'echo "The check failed: the result is incomplete." >&2; exit 2' ERR
export AWS_PAGER=""

if [ $# -gt 0 ]; then
  export KUBECONFIG=$1
fi

# Fargate nodes are not EC2 instances of the account: their provider ID does not end with an instance ID.
nodes=$(kubectl get nodes -o json | jq -c '[.items[]
  | (.spec.providerID // "" | split("/") | last // "") as $id | select($id | startswith("i-"))
  | .metadata.labels as $l
  | {id: $id, name: .metadata.name, region: $l["topology.kubernetes.io/region"],
     group: ($l["eks.amazonaws.com/nodegroup"] // $l["karpenter.sh/nodepool"] // "-"),
     ready: any(.status.conditions[]?; .type == "Ready" and .status == "True")}]')
ids=$(jq -r '.[] | select(.ready) | .id' <<< "$nodes")
region=$(jq -r '[.[].region // empty][0] // ""' <<< "$nodes")
if [ -z "$ids" ]; then
  echo "No Ready EC2 node found." >&2
  exit 2
fi

# A filter, unlike --instance-ids, does not fail when an instance has just been terminated. It takes up to 200 values.
instances=$(xargs -n 100 <<< "$ids" | tr ' ' ',' | while read -r batch; do
  aws ec2 describe-instances ${region:+--region "$region"} --output json \
    --filters "Name=instance-id,Values=$batch" \
    --query 'Reservations[].Instances[].{id: InstanceId, options: MetadataOptions}' < /dev/null || exit 1
done)

report=$(jq -rs '(.[1:] | add // [] | map({key: .id, value: .options}) | from_entries) as $options
  | .[0] | map(select(.ready) | . + {options: $options[.id]}
      | .status = (if .options == null then "NOT_FOUND"
                   elif .options.HttpEndpoint == "disabled" then "OK"
                   elif .options.HttpPutResponseHopLimit > 1 then "HOP_LIMIT"
                   elif .options.HttpTokens != "required" then "IMDSV1_ALLOWED"
                   else "OK" end))
  | sort_by(.status == "OK", .group, .name)[]
  | [.status, .options.HttpPutResponseHopLimit // "-", .options.HttpTokens // "-", .id, .name, .group] | @tsv' \
  <<< "$nodes $instances")

{ printf 'STATUS\tHOP\tTOKENS\tINSTANCE\tNODE\tGROUP\n'; printf '%s\n' "$report"; } |
  awk -F '\t' '{ printf "%-14s %-3s %-8s %-19s %-46s %s\n", $1, $2, $3, $4, $5, $6 }'
echo
cut -f 1 <<< "$report" | sort | uniq -c
jq -r 'map(select(.ready | not) | .name) | if length > 0 then "Not checked, not Ready: " + join(", ") else empty end' <<< "$nodes"

if grep -q '^NOT_FOUND' <<< "$report"; then
  echo "Some instances were not found: are the AWS credentials those of the account of the cluster?" >&2
  exit 2
fi
if grep -qv '^OK' <<< "$report"; then
  exit 1
fi
