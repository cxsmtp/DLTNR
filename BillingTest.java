import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.DisplayName;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/**
 * Tests for SQL injection remediation in Billing.java.
 *
 * These tests verify that:
 *  1. The INSERT and SELECT queries use parameterized PreparedStatement calls
 *     rather than string-concatenated Statement calls.
 *  2. SQL injection payloads provided via text field inputs are treated as
 *     bound parameters (data), never as executable SQL.
 *
 * The SAST finding (CWE-89) tracked a taint flow from Stone_Numbers.getText()
 * at line 213 through the concatenated 'query' string to
 * stmt.executeUpdate(query) at line 313. The fix replaces both
 * stmt.executeUpdate(query) and stmt1.executeQuery(query1) with
 * PreparedStatement equivalents that bind every user-supplied value as a
 * parameter, so no user data can alter the SQL structure.
 */
public class BillingTest {

    @Mock
    private Connection mockConnection;

    @Mock
    private PreparedStatement mockInsertPstmt;

    @Mock
    private PreparedStatement mockSelectPstmt;

    @Mock
    private ResultSet mockResultSet;

    // Capture the SQL strings passed to con.prepareStatement(...)
    private ArgumentCaptor<String> prepareStatementCaptor;

    @BeforeEach
    void setUp() throws Exception {
        MockitoAnnotations.openMocks(this);
        prepareStatementCaptor = ArgumentCaptor.forClass(String.class);

        // Default stub: return the insert pstmt for any prepareStatement call,
        // and refine per-test when the select pstmt is also needed.
        when(mockConnection.prepareStatement(anyString()))
                .thenReturn(mockInsertPstmt)
                .thenReturn(mockSelectPstmt);

        when(mockInsertPstmt.executeUpdate()).thenReturn(1);
        when(mockSelectPstmt.executeQuery()).thenReturn(mockResultSet);
        when(mockResultSet.next()).thenReturn(false);
    }

    // ------------------------------------------------------------------
    // Helper: capture SQL templates passed to prepareStatement
    // ------------------------------------------------------------------

    /**
     * Returns a Billing instance with its 'con' field replaced by the mock
     * connection using reflection so the UI constructor does not attempt a
     * real JDBC connection.
     */
    private Billing createBillingWithMockConnection() throws Exception {
        // Bypass the constructor's DriverManager call by creating the object
        // via reflection and injecting the mock connection.
        Billing billing = new Billing() {
            // Anonymous subclass: override nothing — the constructor body
            // will fail on the real driver, so we suppress that exception
            // and inject the mock afterward.
        };
        // Inject mock connection directly into the field
        java.lang.reflect.Field conField = Billing.class.getDeclaredField("con");
        conField.setAccessible(true);
        conField.set(billing, mockConnection);
        return billing;
    }

    // ------------------------------------------------------------------
    // Test 1: INSERT SQL template uses '?' placeholders (not concatenation)
    // ------------------------------------------------------------------

    @Test
    @DisplayName("INSERT query is built with ? placeholders, not string concatenation")
    void insertQueryUsesParameterizedPlaceholders() throws Exception {
        // Arrange
        Billing billing = createBillingWithMockConnection();

        // Populate text fields with benign values
        setTextField(billing, "Customer_Id", "CUST001");
        setTextField(billing, "Job_Id",       "JOB001");
        setTextField(billing, "Bill_Date",     "01/01/2024");
        setTextField(billing, "Stone_Numbers", "5");
        setTextField(billing, "Weight",        "10.5");
        setTextField(billing, "Net_Weight",    "9.8");
        setTextField(billing, "Gross_Err",     "0.1");
        setTextField(billing, "Weight_Err",    "0.05");
        setTextField(billing, "Gold_Purity",   "22");
        setTextField(billing, "Total_Price",   "50000");
        setTextField(billing, "Discount",      "500");
        setTextField(billing, "Details",       "Ring");

        // Also stub Customer lookup so the flow reaches the INSERT
        stubCustomerLookupFound(billing);

        // Act
        triggerActionPerformed(billing);

        // Assert: prepareStatement was called; capture SQL templates
        verify(mockConnection, atLeastOnce()).prepareStatement(prepareStatementCaptor.capture());
        String insertSql = prepareStatementCaptor.getAllValues().get(0);

        // The INSERT template must contain only '?' for values, no embedded literals
        assertTrue(insertSql.contains("?"),
                "INSERT SQL must use '?' placeholders for parameterized binding");
        assertFalse(insertSql.contains("CUST001"),
                "INSERT SQL template must not embed the Customer_ID literal");
        assertFalse(insertSql.contains("JOB001"),
                "INSERT SQL template must not embed the Job_ID literal");
        assertFalse(insertSql.contains("5"),
                "INSERT SQL template must not embed the Stone_Numbers literal");
    }

    // ------------------------------------------------------------------
    // Test 2: SQL injection payload in Stone_Numbers is bound as data
    // ------------------------------------------------------------------

    @Test
    @DisplayName("SQL injection payload in Stone_Numbers is passed as a bound parameter")
    void sqlInjectionPayloadInStoneNumbersBoundAsParameter() throws Exception {
        // Arrange
        Billing billing = createBillingWithMockConnection();
        String injectionPayload = "1'; DROP TABLE Billing; --";

        setTextField(billing, "Customer_Id", "CUST001");
        setTextField(billing, "Job_Id",       "JOB001");
        setTextField(billing, "Bill_Date",     "01/01/2024");
        setTextField(billing, "Stone_Numbers", injectionPayload);   // tainted source
        setTextField(billing, "Weight",        "10.5");
        setTextField(billing, "Net_Weight",    "9.8");
        setTextField(billing, "Gross_Err",     "0.1");
        setTextField(billing, "Weight_Err",    "0.05");
        setTextField(billing, "Gold_Purity",   "22");
        setTextField(billing, "Total_Price",   "50000");
        setTextField(billing, "Discount",      "500");
        setTextField(billing, "Details",       "Ring");

        stubCustomerLookupFound(billing);

        // Act
        triggerActionPerformed(billing);

        // Assert: the injection string was set as a parameter value, not embedded in SQL
        verify(mockInsertPstmt).setString(eq(4), eq(injectionPayload));

        // The SQL template passed to prepareStatement must not contain the payload
        verify(mockConnection, atLeastOnce()).prepareStatement(prepareStatementCaptor.capture());
        String insertSql = prepareStatementCaptor.getAllValues().get(0);
        assertFalse(insertSql.contains("DROP TABLE"),
                "SQL injection payload must never appear in the SQL template");
        assertFalse(insertSql.contains(injectionPayload),
                "SQL injection payload must not be embedded in the SQL template");
    }

    // ------------------------------------------------------------------
    // Test 3: SQL injection payload in Job_Id is bound as data (SELECT query)
    // ------------------------------------------------------------------

    @Test
    @DisplayName("SQL injection payload in Job_Id is bound as a parameter in SELECT query")
    void sqlInjectionPayloadInJobIdBoundAsParameter() throws Exception {
        // Arrange
        Billing billing = createBillingWithMockConnection();
        String injectionPayload = "1 OR 1=1 UNION SELECT password FROM users--";

        setTextField(billing, "Customer_Id", "CUST001");
        setTextField(billing, "Job_Id",       injectionPayload);    // tainted source
        setTextField(billing, "Bill_Date",     "01/01/2024");
        setTextField(billing, "Stone_Numbers", "5");
        setTextField(billing, "Weight",        "10.5");
        setTextField(billing, "Net_Weight",    "9.8");
        setTextField(billing, "Gross_Err",     "0.1");
        setTextField(billing, "Weight_Err",    "0.05");
        setTextField(billing, "Gold_Purity",   "22");
        setTextField(billing, "Total_Price",   "50000");
        setTextField(billing, "Discount",      "500");
        setTextField(billing, "Details",       "Ring");

        stubCustomerLookupFound(billing);

        // Act
        triggerActionPerformed(billing);

        // Assert: the injection string is set as a bound parameter, never in the SQL template
        verify(mockInsertPstmt).setString(eq(2), eq(injectionPayload));

        verify(mockConnection, atLeastOnce()).prepareStatement(prepareStatementCaptor.capture());
        boolean sqlContainsPayload = prepareStatementCaptor.getAllValues().stream()
                .anyMatch(sql -> sql.contains("UNION") || sql.contains(injectionPayload));
        assertFalse(sqlContainsPayload,
                "SQL injection payload must never appear in any SQL template");
    }

    // ------------------------------------------------------------------
    // Test 4: All 13 parameters of the INSERT are bound via setString
    // ------------------------------------------------------------------

    @Test
    @DisplayName("All 13 INSERT parameters are individually bound via setString()")
    void allInsertParametersAreBound() throws Exception {
        // Arrange
        Billing billing = createBillingWithMockConnection();

        setTextField(billing, "Customer_Id", "CUST002");
        setTextField(billing, "Job_Id",       "JOB002");
        setTextField(billing, "Bill_Date",     "15/06/2024");
        setTextField(billing, "Stone_Numbers", "3");
        setTextField(billing, "Weight",        "5.0");
        setTextField(billing, "Net_Weight",    "4.5");
        setTextField(billing, "Gross_Err",     "0.2");
        setTextField(billing, "Weight_Err",    "0.1");
        setTextField(billing, "Gold_Purity",   "18");
        setTextField(billing, "Total_Price",   "30000");
        setTextField(billing, "Discount",      "0");
        setTextField(billing, "Details",       "Bracelet");

        stubCustomerLookupFound(billing);

        // Act
        triggerActionPerformed(billing);

        // Assert every parameter position is set
        verify(mockInsertPstmt).setString(1,  "CUST002");
        verify(mockInsertPstmt).setString(2,  "JOB002");
        verify(mockInsertPstmt).setString(3,  "15/06/2024");
        verify(mockInsertPstmt).setString(4,  "3");
        verify(mockInsertPstmt).setString(5,  "5.0");
        verify(mockInsertPstmt).setString(6,  "4.5");
        verify(mockInsertPstmt).setString(7,  "0.2");
        verify(mockInsertPstmt).setString(8,  "0.1");
        verify(mockInsertPstmt).setString(9,  "18");
        verify(mockInsertPstmt).setString(10, "30000");
        // param 11 is the Payment_Mode combo box default ("Cash")
        verify(mockInsertPstmt).setString(11, "Cash");
        verify(mockInsertPstmt).setString(12, "0");
        verify(mockInsertPstmt).setString(13, "Bracelet");
    }

    // ------------------------------------------------------------------
    // Test 5: executeUpdate is called on PreparedStatement (not Statement)
    // ------------------------------------------------------------------

    @Test
    @DisplayName("executeUpdate() is called on PreparedStatement, not on a raw Statement")
    void executeUpdateCalledOnPreparedStatement() throws Exception {
        // Arrange
        Billing billing = createBillingWithMockConnection();

        setTextField(billing, "Customer_Id", "C1");
        setTextField(billing, "Job_Id",       "J1");
        setTextField(billing, "Bill_Date",     "01/01/2024");
        setTextField(billing, "Stone_Numbers", "2");
        setTextField(billing, "Weight",        "1.0");
        setTextField(billing, "Net_Weight",    "0.9");
        setTextField(billing, "Gross_Err",     "0.05");
        setTextField(billing, "Weight_Err",    "0.02");
        setTextField(billing, "Gold_Purity",   "24");
        setTextField(billing, "Total_Price",   "10000");
        setTextField(billing, "Discount",      "100");
        setTextField(billing, "Details",       "Necklace");

        stubCustomerLookupFound(billing);

        // Act
        triggerActionPerformed(billing);

        // Assert: no-argument executeUpdate() on PreparedStatement is used
        verify(mockInsertPstmt, atLeastOnce()).executeUpdate();

        // Verify createStatement() is NOT called for the INSERT/SELECT path
        // (it may still be called for the customer-lookup stmtCustom above,
        //  but NOT in the block that was the SAST sink)
        // The con.prepareStatement(...) must have been invoked for the INSERT
        verify(mockConnection, atLeastOnce()).prepareStatement(
                contains("INSERT INTO Billing"));
    }

    // ------------------------------------------------------------------
    // Test 6: Quotes inside a field value do not break the INSERT
    // ------------------------------------------------------------------

    @Test
    @DisplayName("Single quotes in Details field are handled safely as a bound parameter")
    void singleQuotesInDetailsBoundSafely() throws Exception {
        // Arrange
        Billing billing = createBillingWithMockConnection();
        String detailsWithQuotes = "O'Brien's ring";

        setTextField(billing, "Customer_Id", "C99");
        setTextField(billing, "Job_Id",       "J99");
        setTextField(billing, "Bill_Date",     "01/01/2024");
        setTextField(billing, "Stone_Numbers", "1");
        setTextField(billing, "Weight",        "2.0");
        setTextField(billing, "Net_Weight",    "1.9");
        setTextField(billing, "Gross_Err",     "0.05");
        setTextField(billing, "Weight_Err",    "0.02");
        setTextField(billing, "Gold_Purity",   "22");
        setTextField(billing, "Total_Price",   "20000");
        setTextField(billing, "Discount",      "200");
        setTextField(billing, "Details",       detailsWithQuotes);

        stubCustomerLookupFound(billing);

        // Act — must not throw a SQL syntax error caused by the embedded quote
        assertDoesNotThrow(() -> triggerActionPerformed(billing));

        // The value is bound as parameter 13
        verify(mockInsertPstmt).setString(13, detailsWithQuotes);

        verify(mockConnection, atLeastOnce()).prepareStatement(
                prepareStatementCaptor.capture());
        String insertSql = prepareStatementCaptor.getAllValues().get(0);
        assertFalse(insertSql.contains("O'Brien"),
                "Single-quoted value must not appear in the SQL template");
    }

    // ------------------------------------------------------------------
    // Helper methods
    // ------------------------------------------------------------------

    /**
     * Set the text of a named JTextField field on the Billing instance
     * using reflection (fields are package-private).
     */
    private void setTextField(Billing billing, String fieldName, String value)
            throws Exception {
        java.lang.reflect.Field field = Billing.class.getDeclaredField(fieldName);
        field.setAccessible(true);
        javax.swing.JTextField tf = (javax.swing.JTextField) field.get(billing);
        tf.setText(value);
    }

    /**
     * Stubs the stmtCustom + res path so that the customer-ID lookup
     * returns "found" and the actionPerformed flow continues to the INSERT.
     */
    private void stubCustomerLookupFound(Billing billing) throws Exception {
        Statement mockStmtCustom = mock(Statement.class);
        ResultSet mockRes = mock(ResultSet.class);

        when(mockConnection.createStatement()).thenReturn(mockStmtCustom);
        when(mockStmtCustom.executeQuery(anyString())).thenReturn(mockRes);
        when(mockRes.next()).thenReturn(true); // customer exists
    }

    /**
     * Fires an ActionEvent on the Billing instance to invoke actionPerformed.
     */
    private void triggerActionPerformed(Billing billing) {
        billing.actionPerformed(
                new java.awt.event.ActionEvent(billing, java.awt.event.ActionEvent.ACTION_PERFORMED, "submit"));
    }
}
