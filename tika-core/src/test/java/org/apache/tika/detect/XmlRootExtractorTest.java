/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tika.detect;

import java.io.ByteArrayInputStream;

import javax.xml.namespace.QName;

import org.apache.tika.metadata.Metadata;
import org.apache.tika.mime.MediaType;
import org.apache.tika.mime.MimeTypes;
import org.junit.Test;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

/**
 * Test cases for the {@link XmlRootExtractor} class, including the
 * entity expansion defenses.
 *
 * @see <a href="https://nvd.nist.gov/vuln/detail/CVE-2018-11761">CVE-2018-11761</a>
 */
public class XmlRootExtractorTest {

    private static final String SVG_NS = "http://www.w3.org/2000/svg";

    private static final MediaType SVG = MediaType.image("svg+xml");

    //three levels of nested entities: 1 + 10 + 100 = 111 entity expansions.
    //That is far below the JDK's own built-in limit (64000), but above
    //the limit applied by XMLReaderUtils.
    private static final String NESTED_ENTITIES_DTD =
            "<!DOCTYPE svg [\n" +
            " <!ENTITY lol \"lol\">\n" +
            " <!ENTITY lol1 \"&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;\">\n" +
            " <!ENTITY lol2 \"&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;\">\n" +
            "]>\n";

    private static final String BILLION_LAUGHS_DTD =
            "<!DOCTYPE svg [\n" +
            " <!ENTITY lol \"lol\">\n" +
            " <!ENTITY lol1 \"&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;\">\n" +
            " <!ENTITY lol2 \"&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;\">\n" +
            " <!ENTITY lol3 \"&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;\">\n" +
            " <!ENTITY lol4 \"&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;\">\n" +
            " <!ENTITY lol5 \"&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;\">\n" +
            " <!ENTITY lol6 \"&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;\">\n" +
            " <!ENTITY lol7 \"&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;\">\n" +
            " <!ENTITY lol8 \"&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;\">\n" +
            " <!ENTITY lol9 \"&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;\">\n" +
            "]>\n";

    private static final String PLAIN_SVG = "<?xml version=\"1.0\"?>\n" +
            "<svg xmlns=\"" + SVG_NS + "\" width=\"10\"/>";

    private static final String NESTED_ENTITIES_IN_ROOT_ATTRIBUTE = "<?xml version=\"1.0\"?>\n" +
            NESTED_ENTITIES_DTD +
            "<svg xmlns=\"" + SVG_NS + "\" title=\"&lol2;\"/>";

    private static final String BILLION_LAUGHS_IN_ROOT_ATTRIBUTE = "<?xml version=\"1.0\"?>\n" +
            BILLION_LAUGHS_DTD +
            "<svg xmlns=\"" + SVG_NS + "\" title=\"&lol9;\"/>";

    private final XmlRootExtractor extractor = new XmlRootExtractor();

    @Test
    public void testExtractRootElementWithNamespace() throws Exception {
        assertEquals(new QName(SVG_NS, "svg"), extractor.extractRootElement(PLAIN_SVG.getBytes(UTF_8)));
        assertEquals(new QName("urn:tika:test", "root"), extractor.extractRootElement(
                "<?xml version=\"1.0\"?><x:root xmlns:x=\"urn:tika:test\"/>".getBytes(UTF_8)));
    }

    @Test
    public void testExtractRootElementWithFewEntities() throws Exception {
        String xml = "<?xml version=\"1.0\"?>\n" +
                "<!DOCTYPE svg [<!ENTITY ent \"value\">]>\n" +
                "<svg xmlns=\"" + SVG_NS + "\" title=\"&ent;&ent;\"/>";
        assertEquals(new QName(SVG_NS, "svg"), extractor.extractRootElement(xml.getBytes(UTF_8)));
    }

    //CVE-2018-11761: entities referenced from the root element's attributes are expanded
    //before the root element is reported; the expansion limit must stop that.
    @Test(timeout = 30000)
    public void testNestedEntityExpansionInRootAttributeIsLimited() throws Exception {
        assertNull(extractor.extractRootElement(NESTED_ENTITIES_IN_ROOT_ATTRIBUTE.getBytes(UTF_8)));
        assertNull(extractor.extractRootElement(
                new ByteArrayInputStream(NESTED_ENTITIES_IN_ROOT_ATTRIBUTE.getBytes(UTF_8))));
    }

    @Test(timeout = 30000)
    public void testBillionLaughsInRootAttributeIsLimited() throws Exception {
        assertNull(extractor.extractRootElement(BILLION_LAUGHS_IN_ROOT_ATTRIBUTE.getBytes(UTF_8)));
    }

    //MimeTypes uses the XmlRootExtractor on untrusted bytes to refine application/xml
    @Test(timeout = 30000)
    public void testMimeTypesDetectionDoesNotExpandEntities() throws Exception {
        MimeTypes mimeTypes = MimeTypes.getDefaultMimeTypes();
        assertEquals(SVG, mimeTypes.detect(
                new ByteArrayInputStream(PLAIN_SVG.getBytes(UTF_8)), new Metadata()));

        //the root element can't be extracted without expanding the entities,
        //so the document falls back to text/plain as any other non well-formed xml
        assertEquals(MediaType.TEXT_PLAIN, mimeTypes.detect(
                new ByteArrayInputStream(NESTED_ENTITIES_IN_ROOT_ATTRIBUTE.getBytes(UTF_8)), new Metadata()));
        assertEquals(MediaType.TEXT_PLAIN, mimeTypes.detect(
                new ByteArrayInputStream(BILLION_LAUGHS_IN_ROOT_ATTRIBUTE.getBytes(UTF_8)), new Metadata()));
    }
}
