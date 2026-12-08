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
package org.apache.tika.sax;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.apache.tika.metadata.Metadata;
import org.junit.Test;

/**
 * Regression tests for the regular expression denial of service issues in
 * {@link StandardsText} and {@link StandardsExtractingContentHandler}
 * (CVE-2022-30126, CVE-2022-33879).
 */
public class StandardsTextReDoSTest {

    private static String repeat(String s, int count) {
        StringBuilder sb = new StringBuilder(s.length() * count);
        for (int i = 0; i < count; i++) {
            sb.append(s);
        }
        return sb.toString();
    }

    private static List<String> extract(String text) {
        List<String> references = new ArrayList<String>();
        for (StandardReference reference : StandardsText.extractStandardReferences(text, 0)) {
            references.add(reference.toString());
        }
        return references;
    }

    /**
     * A section number followed by a long run of digits made the nested
     * quantifiers of the header expression {@code (\d+\.(\d+\.?)*)} backtrack
     * exponentially.
     */
    @Test(timeout = 20000)
    public void testHeaderSectionNumberReDoS() {
        String text = "1." + repeat("1", 64) + "x";
        extract(text);
    }

    /**
     * A long uppercase token made the organization ({@code [A-Z]\w+}) and the
     * identifier ({@code [A-Z]+...[0-9]{2,}}) parts of the fallback
     * expression backtrack over every split of the token.
     */
    @Test(timeout = 20000)
    public void testFallbackLongUppercaseTokenReDoS() {
        String text = repeat("A", 20000);
        assertTrue(extract(text).isEmpty());
    }

    /**
     * The handler must not hang on a large hostile document.
     */
    @Test(timeout = 20000)
    public void testHandlerLongUppercaseTokenReDoS() throws Exception {
        Metadata metadata = new Metadata();
        StandardsExtractingContentHandler handler =
                new StandardsExtractingContentHandler(new ToTextContentHandler(), metadata);
        char[] chars = repeat("A", 1000000).toCharArray();
        handler.startDocument();
        handler.characters(chars, 0, chars.length);
        handler.endDocument();
        assertEquals(0, metadata.getValues(StandardsExtractingContentHandler.STANDARD_REFERENCES).length);
    }

    /**
     * Only a bounded amount of text is buffered for the standards analysis,
     * while the decorated handler still receives every character.
     */
    @Test(timeout = 20000)
    public void testHandlerBuffersBoundedText() throws Exception {
        String filler = repeat("lorem ipsum dolor sit amet ", 5000);
        String text = "FIPS 197 " + filler + "FIPS 140-2 ";
        assertTrue(text.indexOf("FIPS 140-2") > 100000);

        Metadata metadata = new Metadata();
        ToTextContentHandler downstream = new ToTextContentHandler();
        StandardsExtractingContentHandler handler =
                new StandardsExtractingContentHandler(downstream, metadata);
        char[] chars = text.toCharArray();
        handler.startDocument();
        handler.characters(chars, 0, chars.length);
        handler.endDocument();

        List<String> references = Arrays.asList(
                metadata.getValues(StandardsExtractingContentHandler.STANDARD_REFERENCES));
        assertTrue(references.toString(), references.contains("FIPS 197"));
        assertFalse(references.toString(), references.contains("FIPS 140-2"));
        assertEquals(text, downstream.toString());
    }

    @Test
    public void testHandlerMaxBufferLength() throws Exception {
        String text = "FIPS 197 and FIPS 140-2";

        Metadata metadata = new Metadata();
        StandardsExtractingContentHandler handler =
                new StandardsExtractingContentHandler(new ToTextContentHandler(), metadata);
        handler.setMaxBufferLength(10);
        char[] chars = text.toCharArray();
        handler.startDocument();
        handler.characters(chars, 0, 5);
        handler.characters(chars, 5, chars.length - 5);
        handler.characters(chars, 0, chars.length);
        handler.endDocument();
        assertEquals(Arrays.asList("FIPS 197"), Arrays.asList(
                metadata.getValues(StandardsExtractingContentHandler.STANDARD_REFERENCES)));

        metadata = new Metadata();
        handler = new StandardsExtractingContentHandler(new ToTextContentHandler(), metadata);
        handler.setMaxBufferLength(-1);
        handler.startDocument();
        handler.characters(chars, 0, chars.length);
        handler.endDocument();
        assertEquals(Arrays.asList("FIPS 197", "FIPS 140-2"), Arrays.asList(
                metadata.getValues(StandardsExtractingContentHandler.STANDARD_REFERENCES)));
    }

    /**
     * Uppercase runs with only a few places where the header expression can
     * split a word must not cause excessive backtracking either.
     */
    @Test(timeout = 20000)
    public void testHeaderUppercaseRunIsBounded() {
        String segment = "1.1.1.1.1.1.1.1.1.1.1.1 AB AB AB" + repeat(" A", 300) + "\n";
        assertTrue(extract(repeat(segment, 300)).isEmpty());
    }

    @Test
    public void testApplicableDocumentsHeaderStillDetected() {
        String text = "2.1 APPLICABLE DOCUMENTS\n\n"
                + "The tower shall comply with TIA/ANSI 222-G-1.";
        ArrayList<StandardReference> references =
                StandardsText.extractStandardReferences(text, 0.75);
        assertEquals(1, references.size());
        assertEquals("TIA/ANSI 222-G-1", references.get(0).toString());
        assertEquals(0.75, references.get(0).getScore(), 0.0001);
    }

    @Test
    public void testStandardReferencesStillExtracted() {
        List<String> references = extract(
                "The design shall comply with ANSI/TIA 222-G and FIPS 140-2 requirements.");
        assertEquals(Arrays.asList("ANSI/TIA 222-G", "FIPS 140-2"), references);
    }
}
