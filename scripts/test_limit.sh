#!/bin/bash
# Usage: BASE=http://localhost:8080 MYSQL="mysql -uroot dbname" ./test_limit.sh   (throwaway database only)
B=$BASE/api/v1; n=$RANDOM
T=$(curl -s -d "{\"email\":\"l$n@t.co\",\"password\":\"password123\"}" $B/auth/register | python3 -c 'import sys,json;print(json.load(sys.stdin)["access_token"])'); H="Authorization: Bearer $T"
ID=$(curl -s -H "$H" -d '{"label":"x","card_no":"9"}' $B/cards | python3 -c 'import sys,json;print(json.load(sys.stdin)["id"])')
curl -s -o /dev/null -X POST -H "$H" $B/cards/$ID/activate
$MYSQL -e "insert into card_limits(card_id,limit_amount) values($ID,100)"
$MYSQL -e "begin; select id from cards where id=$ID for update; do sleep(3); commit;" >/dev/null &
sleep 0.5; codes=$(mktemp); echo -n "3 concurrent spends of 100, limit 100 (want one 201, two 202): "
for i in 1 2 3; do curl -s -o /dev/null -w "%{http_code}\n" -H "$H" -H "Idempotency-Key: limit-$n-$i" -d "{\"card_id\":$ID,\"amount\":100,\"description\":\"r\"}" $B/transactions >>$codes & sleep 0.3; done; wait; echo $(sort $codes)
total=$($MYSQL -N -e "select sum(amount) from transactions where card_id=$ID")
echo "total recorded: $total"
[ "$total" = 100 ] && [ "$(sort $codes | tr '\n' ' ')" = "201 202 202 " ]
