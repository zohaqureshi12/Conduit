package io.conduit.support;

import org.springframework.beans.factory.support.BeanDefinitionRegistry;
import org.springframework.beans.factory.support.RootBeanDefinition;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.test.context.ContextConfigurationAttributes;
import org.springframework.test.context.ContextCustomizer;
import org.springframework.test.context.ContextCustomizerFactory;
import org.springframework.test.context.MergedContextConfiguration;

import java.util.List;

// Spring's test framework asks every ContextCustomizerFactory listed in META-INF/spring.factories
// for a customizer, for every Spring test context, whatever annotations the test class has.
// Ours adds a FakeEmailSender as the primary EmailSender, so no test can send real email or
// forget to replace the sender.
public class FakeEmailSenderContextCustomizerFactory implements ContextCustomizerFactory {

    public static final String BEAN_NAME = "fakeEmailSender";

    @Override
    public ContextCustomizer createContextCustomizer(Class<?> testClass,
                                                     List<ContextConfigurationAttributes> configAttributes) {
        return new FakeEmailSenderContextCustomizer();
    }

    static final class FakeEmailSenderContextCustomizer implements ContextCustomizer {

        @Override
        public void customizeContext(ConfigurableApplicationContext context, MergedContextConfiguration mergedConfig) {
            if (!(context instanceof BeanDefinitionRegistry registry)) {
                throw new IllegalStateException("Cannot register FakeEmailSender in " + context.getClass().getName());
            }
            RootBeanDefinition definition = new RootBeanDefinition(FakeEmailSender.class);
            // Primary: wins over SmtpEmailSender wherever an EmailSender is injected.
            definition.setPrimary(true);
            registry.registerBeanDefinition(BEAN_NAME, definition);
        }

        // Customizers are part of the context cache key. All instances are equal, so this one does not
        // split test classes into separate contexts (each one keeps a database pool open).
        @Override
        public boolean equals(Object other) {
            return other != null && other.getClass() == getClass();
        }

        @Override
        public int hashCode() {
            return getClass().hashCode();
        }
    }
}
