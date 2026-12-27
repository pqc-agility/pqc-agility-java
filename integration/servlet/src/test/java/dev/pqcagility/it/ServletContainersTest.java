package dev.pqcagility.it;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import dev.pqcagility.Core;
import dev.pqcagility.PqcaException;
import dev.pqcagility.Pqca;
import java.io.File;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import org.apache.catalina.Context;
import org.apache.catalina.startup.Tomcat;
import org.eclipse.jetty.ee10.servlet.ServletContextHandler;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The web application in Tomcat (JSP, reload) and Jetty (servlet). */
class ServletContainersTest {
  private static final HttpClient HTTP = HttpClient.newHttpClient();

  private static String get(int port, String query) throws Exception {
    HttpResponse<String> r = HTTP.send(
        HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/app/sign?" + query)).build(),
        HttpResponse.BodyHandlers.ofString());
    assertEquals(200, r.statusCode(), r.body());
    return r.body().strip();
  }

  @Test
  void tomcatServesTheJspAndClosesTheHandleOnReload(@TempDir Path tmp) throws Exception {
    Tomcat tomcat = new Tomcat();
    tomcat.setBaseDir(tmp.toString());
    tomcat.setPort(0);
    tomcat.getConnector();
    Context ctx = tomcat.addWebapp("/app", new File("src/main/webapp").getAbsolutePath());
    tomcat.start();
    try {
      int port = tomcat.getConnector().getLocalPort();
      String expected = "valid=true version=" + Pqca.version();
      assertEquals(expected, get(port, "message=hello"));
      assertEquals(expected, get(port, "message=hello&view=plain"));

      // A reload (what a redeploy does) closes the old handle and opens a new one.
      Core before = (Core) ctx.getServletContext().getAttribute(PqcaListener.ATTRIBUTE);
      ctx.reload();
      Core after = (Core) ctx.getServletContext().getAttribute(PqcaListener.ATTRIBUTE);
      assertEquals("closed", assertThrows(PqcaException.class, () -> before.digest("SHA-256", new byte[1])).reason());
      assertEquals(32, after.digest("SHA-256", new byte[1]).length);
      assertEquals(expected, get(port, "message=again"));
    } finally {
      tomcat.stop();
      tomcat.destroy();
    }
  }

  @Test
  void jettyServesTheServlet() throws Exception {
    Server server = new Server();
    ServerConnector connector = new ServerConnector(server);
    connector.setPort(0);
    server.addConnector(connector);
    ServletContextHandler handler = new ServletContextHandler("/app");
    PqcaListener listener = new PqcaListener();
    handler.addEventListener(listener);
    handler.addServlet(SignServlet.class, "/sign");
    server.setHandler(handler);
    server.start();
    try {
      assertEquals("valid=true version=" + Pqca.version(), get(connector.getLocalPort(), "message=hello&view=plain"));
    } finally {
      server.stop();
    }
    assertEquals(null, handler.getServletContext().getAttribute(PqcaListener.ATTRIBUTE));
  }
}
