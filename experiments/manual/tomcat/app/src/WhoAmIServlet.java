import java.io.IOException;
import java.security.Principal;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/** The HTTP "protected read". It is behind the security constraint, so an unauthenticated
 *  request never reaches it (Tomcat returns 401 first); authenticated, it echoes the user. */
@WebServlet("/whoami")
public class WhoAmIServlet extends HttpServlet {
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        Principal p = req.getUserPrincipal();
        if (p == null) {
            resp.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            return;
        }
        // Force an HTTP session so a JSESSIONID is issued: the WebSocket handshake carries this
        // cookie, which binds the (authenticated) socket to the session Tomcat tracks for close.
        req.getSession(true);
        resp.setContentType("application/json");
        resp.getWriter().write("{\"user\":\"" + p.getName() + "\"}");
    }
}
