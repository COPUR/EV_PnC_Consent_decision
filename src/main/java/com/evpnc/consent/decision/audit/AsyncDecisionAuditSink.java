package com.evpnc.consent.decision.audit;

import com.evpnc.consent.decision.model.DecisionLoggedEvent;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Non-blocking virtual-thread async audit sink emitting {@code ev.consent.decision-logged.v1} events.
 */
public class AsyncDecisionAuditSink implements DecisionAuditSink, AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(AsyncDecisionAuditSink.class);

    private final int maxBufferedEvents;
    private final ExecutorService executor;
    private final ConcurrentLinkedDeque<DecisionLoggedEvent> buffer = new ConcurrentLinkedDeque<>();
    private final AtomicInteger bufferedCount = new AtomicInteger();
    private final AtomicLong publishedCount = new AtomicLong();

    public AsyncDecisionAuditSink(int maxBufferedEvents) {
        if (maxBufferedEvents < 1) {
            throw new IllegalArgumentException("maxBufferedEvents must be >= 1");
        }
        this.maxBufferedEvents = maxBufferedEvents;
        this.executor = Executors.newVirtualThreadPerTaskExecutor();
    }

    @Override
    public void publishAsync(DecisionLoggedEvent event) {
        Objects.requireNonNull(event, "event must not be null");
        executor.execute(() -> record(event));
    }

    private void record(DecisionLoggedEvent event) {
        buffer.addLast(event);
        int size = bufferedCount.incrementAndGet();
        while (size > maxBufferedEvents && buffer.pollFirst() != null) {
            size = bufferedCount.decrementAndGet();
        }
        publishedCount.incrementAndGet();
        log.debug("Emitted {} ce_id={} decisionId={} outcome={}",
                DecisionLoggedEvent.TOPIC,
                event.eventId(),
                event.subject(),
                event.payload().outcome());
    }

    @Override
    public List<DecisionLoggedEvent> recentEvents() {
        return List.copyOf(buffer);
    }

    @Override
    public long totalPublishedCount() {
        return publishedCount.get();
    }

    public void clear() {
        buffer.clear();
        bufferedCount.set(0);
        publishedCount.set(0);
    }

    @Override
    public void close() {
        executor.shutdown();
    }
}
