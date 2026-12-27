# Framework and deployment tests

A separate Gradle build, so the library gains no dependencies; it uses the library from the build one folder up. Each test runs PQC Agility the way an application in that framework would.

| Folder | What it checks |
| :--- | :--- |
| `spring-boot` | Spring Boot 4.2.0: one `Core` as a bean, closed by Spring on shutdown; 500 calls on virtual threads, never more at once than a semaphore allows (a native call holds its carrier thread) |
| `activej` | ActiveJ 5.5: 200 calls through `Promise.ofBlocking` on a worker pool; none runs on the event loop thread, and the loop is never blocked for 250 ms |
| `servlet` | A web application (a `ServletContextListener` that opens and closes the handle, a servlet, a JSP page) in embedded Tomcat 11.0.30, including a reload, and in embedded Jetty 12.1.16 |
| `deploy/tomcat.sh` | The same WAR in the Tomcat 11.0.30 container image, redeployed without a restart, with the JARs inside the WAR or in Tomcat's `lib` folder (`SHARED=1`); prints the JNA cleaner threads and class loaders left after garbage collection |

Run them with the Rust core's library for your platform:

```sh
cd integration
PQCA_LIBRARY=/path/to/libpqc_agility.so gradle test
gradle :servlet:war
PQCA_LIBRARY_DIR=/path/to/lib-folder SHARED=1 REDEPLOYS=3 deploy/tomcat.sh
```

Spring Boot and Jetty need Java 21; the library itself needs Java 17.
