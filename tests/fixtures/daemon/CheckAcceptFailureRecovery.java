import com.google.gson.JsonObject;
import ghidra.app.script.GhidraScript;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.lang.reflect.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.*;

public class CheckAcceptFailureRecovery extends GhidraScript {
  static Object get(Class<?> type, String name, Object target) throws Exception {
    Field field = type.getDeclaredField(name);
    field.setAccessible(true);
    return field.get(target);
  }

  static Object invoke(Class<?> type, String name, Object target) throws Exception {
    Method method = type.getDeclaredMethod(name);
    method.setAccessible(true);
    return method.invoke(target);
  }

  public void run() throws Exception {
    ClassLoader loader =
        StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE)
            .walk(
                frames ->
                    frames
                        .map(StackWalker.StackFrame::getDeclaringClass)
                        .filter(
                            type ->
                                type.getName()
                                    .equals(
                                        String.join(".", "ghidracli", "script", "ScriptCommands")))
                        .findFirst()
                        .orElseThrow())
            .getClassLoader();
    Class<?> type = loader.loadClass(String.join(".", "ghidracli", "runtime", "BridgeServer"));
    Class<?> replyType = loader.loadClass(String.join(".", "ghidracli", "runtime", "BridgeReply"));
    Method immediate = replyType.getDeclaredMethod("immediate", JsonObject.class);
    immediate.setAccessible(true);
    Constructor<?> constructor =
        type.getDeclaredConstructor(
            Function.class, Runnable.class, BooleanSupplier.class, Consumer.class);
    constructor.setAccessible(true);
    CountDownLatch failedAccept = new CountDownLatch(1);
    AtomicInteger shutdowns = new AtomicInteger();
    // The drain that follows the accept failure never completes, as when the
    // final save fails and the bridge resumes accepting work.
    Object server =
        constructor.newInstance(
            (Function<String, Object>)
                line -> {
                  JsonObject response = new JsonObject();
                  response.addProperty("request", line);
                  try {
                    return immediate.invoke(null, response);
                  } catch (ReflectiveOperationException error) {
                    throw new IllegalStateException(error);
                  }
                },
            (Runnable)
                () -> {
                  shutdowns.incrementAndGet();
                  failedAccept.countDown();
                },
            (BooleanSupplier) () -> false,
            (Consumer<String>) message -> {});
    ServerSocket listener = (ServerSocket) get(type, "serverSocket", server);
    // Every accept() fails until the timeout is lifted.
    listener.setSoTimeout(100);
    try {
      invoke(type, "start", server);
      if (!failedAccept.await(5, TimeUnit.SECONDS)) {
        throw new IllegalStateException("The accept failure was not reported");
      }
      // Long enough for several more accept() calls to fail.
      Thread.sleep(3500);
      if (shutdowns.get() != 1) {
        throw new IllegalStateException(
            "A lasting failure repeated the final save: " + shutdowns.get() + " requests");
      }
      listener.setSoTimeout(0);
      try (Socket client = new Socket("127.0.0.1", (Integer) invoke(type, "port", server))) {
        client.setSoTimeout(10000);
        client.getOutputStream().write("after-failure\n".getBytes(StandardCharsets.UTF_8));
        String reply =
            new BufferedReader(
                    new InputStreamReader(client.getInputStream(), StandardCharsets.UTF_8))
                .readLine();
        if (reply == null || !reply.contains("after-failure")) {
          throw new IllegalStateException("Unexpected reply: " + reply);
        }
      } catch (SocketTimeoutException error) {
        throw new IllegalStateException("The listener stopped accepting after one failure", error);
      }
    } finally {
      invoke(type, "close", server);
    }
    Thread acceptor = (Thread) get(type, "acceptor", server);
    if (acceptor.isAlive()) throw new IllegalStateException("Close left the acceptor running");
    println("listener survives accept failures");
  }
}
