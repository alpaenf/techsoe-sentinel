<?php
// Phase 1 discovery fixture (PHP)
function greet(string $name): string {
    return "Hello, " . htmlspecialchars($name, ENT_QUOTES, 'UTF-8');
}
