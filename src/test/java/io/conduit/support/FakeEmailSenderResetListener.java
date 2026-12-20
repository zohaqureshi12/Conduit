package io.conduit.support;

import org.springframework.test.context.TestContext;
import org.springframework.test.context.support.AbstractTestExecutionListener;

// Empties the FakeEmailSender and switches "fail" mode off before every test method, so nothing a
// previous test (in a shared context) sent or set can leak into the next one. Registered in
// META-INF/spring.factories, so it runs for every Spring test. Runs before the test's own @BeforeEach,
// so a test can still call failSends(true) there.
public class FakeEmailSenderResetListener extends AbstractTestExecutionListener {

    @Override
    public void beforeTestMethod(TestContext testContext) {
        // Never start a context just to reset it.
        if (!testContext.hasApplicationContext()) {
            return;
        }
        testContext.getApplicationContext()
                .getBeanProvider(FakeEmailSender.class)
                .ifAvailable(FakeEmailSender::reset);
    }
}
