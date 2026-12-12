package io.conduit.security;

import io.conduit.logging.RequestIdFilter;
import jakarta.servlet.DispatcherType;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;

@Configuration
public class FilterConfig {

    // Runs first among everything that can reject or log. Only Boot's character-encoding filter
    // (Integer.MIN_VALUE) comes before it, and that one never rejects a request or logs.
    // Spring Security is at -100 and BodySizeLimitFilter at 1, so both run after this.
    @Bean
    public FilterRegistrationBean<RequestIdFilter> requestIdFilter() {
        FilterRegistrationBean<RequestIdFilter> registration = new FilterRegistrationBean<>(new RequestIdFilter());
        registration.addUrlPatterns("/*");
        // ERROR too: Tomcat's /error pass must log with the same id (see RequestIdFilter).
        registration.setDispatcherTypes(DispatcherType.REQUEST, DispatcherType.ERROR);
        registration.setOrder(Ordered.HIGHEST_PRECEDENCE + 1);
        return registration;
    }

    @Bean
    public FilterRegistrationBean<BodySizeLimitFilter> bodySizeLimitFilter(
            @Value("${conduit.ingest.max-body-bytes}") long maxBytes) {
        FilterRegistrationBean<BodySizeLimitFilter> registration =
                new FilterRegistrationBean<>(new BodySizeLimitFilter(maxBytes));
        registration.addUrlPatterns("/hooks/*");
        registration.setOrder(1);
        return registration;
    }
}
