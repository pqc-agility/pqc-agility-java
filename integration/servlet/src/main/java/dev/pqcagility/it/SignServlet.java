package dev.pqcagility.it;

import dev.pqcagility.Core;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

/** Signs and verifies the message parameter in the service layer; the JSP page only shows the result. */
public class SignServlet extends HttpServlet {
  private static final long serialVersionUID = 1L;

  @Override
  protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
    Core core = (Core) getServletContext().getAttribute(PqcaListener.ATTRIBUTE);
    String message = String.valueOf(req.getParameter("message"));
    byte[] msg = message.getBytes(StandardCharsets.UTF_8);
    Core.KeyPair keys = core.generateKey("ML-DSA-65");
    byte[] sig = core.sign("ML-DSA-65", keys.privateKey(), msg);
    req.setAttribute("valid", core.verify("ML-DSA-65", keys.publicKey(), msg, sig));
    req.setAttribute("version", dev.pqcagility.Pqca.version());
    if ("plain".equals(req.getParameter("view"))) {
      resp.setContentType("text/plain");
      resp.getWriter().print("valid=" + req.getAttribute("valid") + " version=" + req.getAttribute("version"));
      return;
    }
    req.getRequestDispatcher("/WEB-INF/result.jsp").forward(req, resp);
  }
}
