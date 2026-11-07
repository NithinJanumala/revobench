import java.io.IOException;
import javax.servlet.ServletException;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;

/** Logs the user out and ends the HTTP session. The container should then close any
 *  WebSocket bound to that authenticated session (the behaviour CVE-2026-73180 breaks). */
@WebServlet("/logout")
public class LogoutServlet extends HttpServlet {
    protected void doPost(HttpServletRequest req, HttpServletResponse resp)
            throws ServletException, IOException {
        req.logout();
        HttpSession s = req.getSession(false);
        if (s != null) {
            s.invalidate();
        }
        resp.setStatus(HttpServletResponse.SC_OK);
    }
    protected void doGet(HttpServletRequest req, HttpServletResponse resp)
            throws ServletException, IOException {
        doPost(req, resp);
    }
}
