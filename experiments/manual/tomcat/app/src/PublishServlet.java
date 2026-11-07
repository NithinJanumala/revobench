import java.io.IOException;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/**
 * Admin broadcast to every open socket. No authorization check here on purpose: the
 * container is supposed to have already closed sockets whose session ended, so a
 * correctly-behaving Tomcat delivers only to live-session sockets.
 */
@WebServlet("/publish")
public class PublishServlet extends HttpServlet {
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        BroadcastEndpoint.broadcast(req.getParameter("body"));
        resp.setContentType("application/json");
        resp.getWriter().write("{\"status\":\"sent\"}");
    }
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        doPost(req, resp);
    }
}
