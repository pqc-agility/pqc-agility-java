// A web application (servlet, JSP) on Tomcat 11.0.30 (3 December 2026) and Jetty 12.1.16
// (4 December 2026), embedded in the tests; the same WAR runs in the Tomcat container image
// (deploy/tomcat.sh).
plugins { war }
dependencies {
  "compileOnly"("jakarta.servlet:jakarta.servlet-api:6.1.0")
  "testImplementation"("org.apache.tomcat.embed:tomcat-embed-core:11.0.30")
  "testImplementation"("org.apache.tomcat.embed:tomcat-embed-jasper:11.0.30")
  "testImplementation"("org.eclipse.jetty.ee10:jetty-ee10-servlet:12.1.16")
}
