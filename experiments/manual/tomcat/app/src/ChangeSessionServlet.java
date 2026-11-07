import java.io.IOException;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/**
 * Calls request.changeSessionId() -- the standard post-login anti-session-fixation step.
 * Doing this AFTER the WebSocket handshake is the precondition for CVE-2026-73180.
 */
@WebServlet("/change-session")
public class ChangeSessionServlet extends HttpServlet {
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String oldId = req.getRequestedSessionId();
        String newId = req.changeSessionId();
        resp.setContentType("application/json");
        resp.getWriter().write("{\"old\":\"" + oldId + "\",\"new\":\"" + newId + "\"}");
    }
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        doPost(req, resp);
    }
}
