# Build the tiny test webapp INSIDE the official Tomcat image (its -jdk17 variant ships javac),
# so no Java install is needed on the host. TOMCAT_TAG selects 9.0.120 (vulnerable) or 9.0.121.
ARG TOMCAT_TAG=9.0.120-jdk17
FROM tomcat:${TOMCAT_TAG}

COPY app/web.xml /usr/local/tomcat/webapps/app/WEB-INF/web.xml
COPY app/login.html /usr/local/tomcat/webapps/app/login.html
COPY app/error.html /usr/local/tomcat/webapps/app/error.html
COPY app/src /tmp/src
RUN javac -cp "/usr/local/tomcat/lib/servlet-api.jar:/usr/local/tomcat/lib/websocket-api.jar" \
      -d /usr/local/tomcat/webapps/app/WEB-INF/classes /tmp/src/*.java

# Realm is generated from env at startup (no secrets in the image).
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN sed -i 's/\r$//' /usr/local/bin/entrypoint.sh && chmod +x /usr/local/bin/entrypoint.sh

EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
