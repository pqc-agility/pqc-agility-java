package dev.pqcagility.it;

import dev.pqcagility.Core;
import jakarta.servlet.ServletContextEvent;
import jakarta.servlet.ServletContextListener;
import java.util.Map;

/** Opens one handle when the web application starts and closes it when it stops or is redeployed. */
public class PqcaListener implements ServletContextListener {
  public static final String ATTRIBUTE = "dev.pqcagility.core";

  @Override
  public void contextInitialized(ServletContextEvent e) {
    e.getServletContext().setAttribute(ATTRIBUTE, new Core(Map.of("config_version", 1, "profile", "development")));
  }

  @Override
  public void contextDestroyed(ServletContextEvent e) {
    Object core = e.getServletContext().getAttribute(ATTRIBUTE);
    e.getServletContext().removeAttribute(ATTRIBUTE);
    if (core instanceof Core c) c.close();
  }
}
