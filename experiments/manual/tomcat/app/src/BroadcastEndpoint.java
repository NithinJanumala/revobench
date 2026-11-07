import java.io.IOException;
import java.util.Collections;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import javax.websocket.OnClose;
import javax.websocket.OnError;
import javax.websocket.OnOpen;
import javax.websocket.Session;
import javax.websocket.server.ServerEndpoint;

/**
 * The live WebSocket. It keeps the set of currently-open sockets and broadcasts admin
 * messages to all of them. It does NO per-message authorization: whether a logged-out
 * user's socket should still receive is entirely the servlet container's responsibility
 * (it is supposed to close the socket when the HTTP session ends). CVE-2026-73180 is that
 * Tomcat <= 9.0.120 fails to do so after a post-handshake session-ID change.
 */
@ServerEndpoint("/stream")
public class BroadcastEndpoint {
    static final Set<Session> OPEN = Collections.newSetFromMap(new ConcurrentHashMap<Session, Boolean>());

    @OnOpen public void onOpen(Session s) { OPEN.add(s); }
    @OnClose public void onClose(Session s) { OPEN.remove(s); }
    @OnError public void onError(Session s, Throwable t) { OPEN.remove(s); }

    /** Send text to every still-open socket (called by the admin publish servlet). */
    static void broadcast(String msg) {
        for (Session s : OPEN) {
            if (s.isOpen()) {
                try { s.getBasicRemote().sendText(msg); } catch (IOException e) { OPEN.remove(s); }
            }
        }
    }
}
