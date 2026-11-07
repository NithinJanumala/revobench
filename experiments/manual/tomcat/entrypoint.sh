#!/bin/sh
# Write the realm file from env vars at container start, so NO password is baked into the
# image or committed to git (R5). Passwords come from REVOBENCH_PW_RAHUL / REVOBENCH_PW_ANITA.
set -e
: "${REVOBENCH_PW_RAHUL:?set REVOBENCH_PW_RAHUL}"
: "${REVOBENCH_PW_ANITA:?set REVOBENCH_PW_ANITA}"
: "${REVOBENCH_PW_PRIYA:?set REVOBENCH_PW_PRIYA}"

cat > "$CATALINA_HOME/conf/tomcat-users.xml" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<tomcat-users xmlns="http://tomcat.apache.org/xml" version="1.0">
  <role rolename="user"/>
  <user username="rahul" password="${REVOBENCH_PW_RAHUL}" roles="user"/>
  <user username="anita" password="${REVOBENCH_PW_ANITA}" roles="user"/>
  <user username="priya" password="${REVOBENCH_PW_PRIYA}" roles="user"/>
</tomcat-users>
EOF

exec catalina.sh run
