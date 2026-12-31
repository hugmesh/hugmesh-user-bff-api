package net.hugmesh.userbff.svg;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class SvgPictureCheckTest {

    private static String svg(String inner) {
        return "<svg xmlns=\"http://www.w3.org/2000/svg\" xmlns:xlink=\"http://www.w3.org/1999/xlink\" viewBox=\"0 0 9 9\">" + inner + "</svg>";
    }

    @Test
    void takesAFinishedSticker() {
        assertThat(SvgPictureCheck.isOnlyADrawing(svg("<style>.a{fill:var(--a);filter:url(#f)}</style><defs><filter id='f'>"
                + "<feMorphology operator='dilate' radius='2'/><feFlood flood-color='#fff'/></filter></defs><g filter='url(#f)' "
                + "style='opacity:.5'><path class='a' d='M0 0'/></g><text font-family=\"system-ui, 'Segoe UI'\">hi &amp; bye</text>"))).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "<script>1</script>", "<g onload='1'/>", "<foreignObject/>", "<image/>", "<use href='#a'/>", "<a/>", "<animate/>",
        "<path xlink:href='#a'/>", "<g style='fill:url(https://e.example/x)'/>", "<g fill='url( //e.example)'/>",
        "<style>@import 'x';</style>", "<style>a{b:\\75rl(x)}</style>", "<style>a{b:url('#ok') url(\"//e\")}</style>",
        "<?xml-stylesheet href='x'?>", "<g>"})
    void refusesWhatRunsLoadsOrLinks(String inner) {
        assertThat(SvgPictureCheck.isOnlyADrawing(svg(inner))).isFalse();
    }

    @Test
    void refusesOtherDocuments() {
        assertThat(SvgPictureCheck.isOnlyADrawing("<html/>")).isFalse();
        assertThat(SvgPictureCheck.isOnlyADrawing("<!DOCTYPE svg [<!ENTITY a 'b'>]><svg>&a;</svg>")).isFalse();
    }
}
