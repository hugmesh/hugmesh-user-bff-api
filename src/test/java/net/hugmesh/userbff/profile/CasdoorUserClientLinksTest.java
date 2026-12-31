package net.hugmesh.userbff.profile;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.util.UriComponentsBuilder;
import reactor.core.publisher.Mono;

/** Reading every linked account from a stand-in that pages like Casdoor: past the end it repeats the last page. */
class CasdoorUserClientLinksTest {

    final List<Integer> asked = new ArrayList<>();

    private CasdoorUserClient withAccounts(int total) {
        return new CasdoorUserClient(WebClient.builder().baseUrl("http://casdoor").exchangeFunction(r -> {
            var q = UriComponentsBuilder.fromUri(r.url()).build().getQueryParams();
            int size = Integer.parseInt(q.getFirst("pageSize"));
            int page = Integer.parseInt(q.getFirst("p"));
            asked.add(page);
            int shown = Math.min(page, Math.max(1, (total + size - 1) / size));
            String users = IntStream.range((shown - 1) * size, Math.min(total, shown * size))
                    .mapToObj(i -> "{\"name\":\"u" + i + "\",\"custom\":\"" + (i % 2 == 0 ? "id" + i : "") + "\"}")
                    .collect(Collectors.joining(","));
            return Mono.just(ClientResponse.create(HttpStatus.OK).header("Content-Type", "application/json")
                    .body("{\"status\":\"ok\",\"data\":[" + users + "],\"data2\":" + total + "}").build());
        }).build(), "org");
    }

    @Test
    void readsEveryPageOnceAlsoWhenTheLastOneIsFull() {
        int full = 2 * CasdoorUserClient.LINK_PAGE;
        assertThat(withAccounts(full).linksOf("custom").block()).hasSize(full / 2).containsEntry("id38", "u38");
        assertThat(asked).containsExactly(1, 2);
        asked.clear();
        assertThat(withAccounts(full + 1).linksOf("custom").block()).hasSize(full / 2 + 1);
        assertThat(asked).containsExactly(1, 2, 3);
        asked.clear();
        assertThat(withAccounts(0).linksOf("custom").block()).isEmpty();
        assertThat(asked).containsExactly(1);
    }

    @Test
    void anUnreadableAnswerIsAnError() {
        var broken = new CasdoorUserClient(WebClient.builder().exchangeFunction(r -> Mono.just(ClientResponse
                .create(HttpStatus.OK).header("Content-Type", "application/json").body("{\"status\":\"error\"}").build())).build(), "org");
        assertThatThrownBy(() -> broken.linksOf("custom").block()).isInstanceOf(IllegalStateException.class);
    }
}
