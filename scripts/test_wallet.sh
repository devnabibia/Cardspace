#!/bin/bash
# Usage: BASE=http://localhost:8080 MYSQL="mysql -uroot dbname" ./test_wallet.sh   (throwaway database only)
B=$BASE/api/v1; n=$RANDOM
reg(){ curl -s -d "{\"email\":\"$1\",\"password\":\"password123\"}" $B/auth/register | python3 -c 'import sys,json;d=json.load(sys.stdin);print(d["access_token"],d["user"]["id"])'; }
read A AID <<<"$(reg a$n@t.co)"; read C CID <<<"$(reg b$n@t.co)"; H="Authorization: Bearer $A"
send(){ curl -s -o /dev/null -w "%{http_code} " -H "$H" -H "Idempotency-Key: $1" -d "{\"recipient_email\":\"b$n@t.co\",\"amount\":$2,\"pin\":\"${3:-123456}\"}" $B/wallet/transfers; }
curl -s -o /dev/null -X PUT -H "$H" -d '{"pin":"123456"}' $B/wallet/pin
for t in $A $C; do curl -s -o /dev/null -H "Authorization: Bearer $t" $B/wallet; done
acct(){ $MYSQL -N -e "select id from wallet_accounts where user_id=$1"; }
bal(){ $MYSQL -N -e "select coalesce(sum(amount_signed),0) from wallet_entries where account_id=$(acct $1)"; }
# Fund the sender with KES 100 from the other wallet
$MYSQL -e "insert into wallet_transfers(reference,sender_account_id,recipient_account_id,amount,idempotency_key,request_hash) values('seed$n',$(acct $CID),$(acct $AID),100,'seed$n','x'); insert into wallet_entries(transfer_id,account_id,amount_signed) values(last_insert_id(),$(acct $CID),-100),(last_insert_id(),$(acct $AID),100);"
echo "over balance (want 409): $(send over$n 101)"
echo "wrong PIN (want 401):    $(send bad$n 1 000000)"
# Hold the sender's wallet lock so three transfers queue up behind it at once
$MYSQL -e "begin; select id from wallet_accounts where id=$(acct $AID) for update; do sleep(3); commit;" >/dev/null &
sleep 0.5; echo -n "3 concurrent sends of 100 (want one 201): "; for i in 1 2 3; do send race$n-$i 100 & sleep 0.3; done; wait; echo
echo "sender balance (want 0): $(bal $AID)"
[ "$(bal $AID)" = 0 ]
