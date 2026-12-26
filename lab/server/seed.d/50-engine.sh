# shellcheck shell=bash
# Engine fixtures, sourced by seed.sh (registry: lab/REGISTRY.md, testkit::lab ENGINE*).
eng=${nfs:?}/engine
mkd 0755 0:0 "$eng"

mkd 0755 0:0 "$eng/homes"
for uid in $(seq 1000 1299); do
    mkd 0700 "$uid:$uid" "$eng/homes/u$uid"
    put 0600 "$uid:$uid" "$eng/homes/u$uid/.bash_history" $'ls -la\n'
    put 0600 "$uid:$uid" "$eng/homes/u$uid/.env" "DB_PASSWORD=$(rand_alnum 16)"$'\n'
done

mkd 0755 0:0 "$eng/nested"
put 0644 0:0 "$eng/nested/inner.env" "DB_PASSWORD=$(rand_alnum 16)"$'\n'
put 0644 0:0 "$eng/nested/readme.txt" $'niffler lab fixture\n'

mkd 0755 0:0 "$eng/loop"
ln -s .. "$eng/loop/a"
ln -s .. "$eng/loop/up.env"

{
    printf 'service started\n'
    head -c 4096 /dev/zero
    printf 'password=%s\n' "$(rand_alnum 16)"
} | put_from 0644 0:0 "$eng/logs/app.log"

baseline "$eng"
baseline "$eng/nested"
