import javax.servlet.http.HttpSession;
import javax.websocket.HandshakeResponse;
import javax.websocket.server.HandshakeRequest;
import javax.websocket.server.ServerEndpointConfig;

/** Captures, at the WS handshake, whether the request was authenticated and had a session.
 *  Used to diagnose why Tomcat does/doesn't track the socket for close-on-session-end. */
public class HttpSessionConfigurator extends ServerEndpointConfig.Configurator {
    @Override
    public void modifyHandshake(ServerEndpointConfig config, HandshakeRequest request,
                                HandshakeResponse response) {
        Object principal = request.getUserPrincipal();
        config.getUserProperties().put("principal",
                principal != null ? request.getUserPrincipal().getName() : "null");
        Object sess = request.getHttpSession();
        config.getUserProperties().put("httpSessionId",
                sess != null ? ((HttpSession) sess).getId() : "null");
        boolean hadAuth = request.getHeaders().keySet().stream()
                .anyMatch(k -> k.equalsIgnoreCase("authorization"));
        config.getUserProperties().put("hadAuth", String.valueOf(hadAuth));
    }
}
