// Function to send the command to the server
function sendCommand() {
    let commandInput = document.getElementById("commandInput");
    let command = commandInput ? commandInput.value.trim() : ""; // Ensure command input exists and strip extra spaces

    // If command is empty, display an error message and return
    if (!command) {
        alert("Please enter a command.");
        return;
    }

    // Send the command to the backend
    fetch("/execute", {
        method: "POST",
        body: JSON.stringify({ command: command }),
        headers: { "Content-Type": "application/json" }
    })
    .then(response => {
        // Check if response is successful (status 200)
        if (!response.ok) {
            throw new Error("Failed to execute command. Status: " + response.status);
        }
        return response.json();
    })
    .then(data => {
        // Display the parsed command and execution result
        document.getElementById("parsedCommand").innerText = JSON.stringify(data.parsed_command, null, 2);
        document.getElementById("executionResult").innerText = data.execution_result;

        // Clear the command input field
        if (commandInput) {
            commandInput.value = "";
        }
    })
    .catch(error => {
        // Display error message if something goes wrong
        document.getElementById("executionResult").innerText = "Error: " + error.message;
        console.error("Error:", error);
    });
}

// Executes command when "Enter" is pressed
function handleKeyPress(event) {
    if (event.key === "Enter") {
        event.preventDefault();  // Prevent form submission if inside a form
        sendCommand();
    }
}

// Add an event listener to the command input for "Enter" key press
document.getElementById("commandInput").addEventListener("keypress", handleKeyPress);
