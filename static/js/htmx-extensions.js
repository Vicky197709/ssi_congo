// HTMX Extensions for SSI Finance Inclusive

// Extension for showing loading indicator
htmx.defineExtension('loading-indicator', {
    onEvent: function(name, evt) {
        if (name === 'htmx:beforeRequest') {
            const indicator = document.querySelector('.htmx-indicator');
            if (indicator) {
                indicator.style.display = 'block';
            }
        } else if (name === 'htmx:afterRequest') {
            const indicator = document.querySelector('.htmx-indicator');
            if (indicator) {
                indicator.style.display = 'none';
            }
        }
    }
});

// Extension for handling errors
htmx.defineExtension('error-handler', {
    onEvent: function(name, evt) {
        if (name === 'htmx:responseError') {
            console.error('HTMX Error:', evt.detail.xhr);
            // Show error message to user
            const errorDiv = document.createElement('div');
            errorDiv.className = 'alert alert-danger alert-dismissible fade show';
            errorDiv.innerHTML = `
                Une erreur s'est produite. Veuillez réessayer.
                <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
            `;
            document.querySelector('main').prepend(errorDiv);
        }
    }
});

// Initialize Bootstrap tooltips
document.addEventListener('DOMContentLoaded', function() {
    var tooltipTriggerList = [].slice.call(document.querySelectorAll('[data-bs-toggle="tooltip"]'));
    var tooltipList = tooltipTriggerList.map(function (tooltipTriggerEl) {
        return new bootstrap.Tooltip(tooltipTriggerEl);
    });
    
    // Initialize Bootstrap popovers
    var popoverTriggerList = [].slice.call(document.querySelectorAll('[data-bs-toggle="popover"]'));
    var popoverList = popoverTriggerList.map(function (popoverTriggerEl) {
        return new bootstrap.Popover(popoverTriggerEl);
    });
});

// Auto-dismiss alerts after 5 seconds
setTimeout(function() {
    const alerts = document.querySelectorAll('.alert');
    alerts.forEach(function(alert) {
        const bsAlert = new bootstrap.Alert(alert);
        bsAlert.close();
    });
}, 5000);

// Copy to clipboard function
function copyToClipboard(text) {
    navigator.clipboard.writeText(text).then(function() {
        // Show success message
        const toast = document.createElement('div');
        toast.className = 'toast align-items-center text-white bg-success border-0';
        toast.setAttribute('role', 'alert');
        toast.innerHTML = `
            <div class="d-flex">
                <div class="toast-body">
                    Copié dans le presse-papier!
                </div>
                <button type="button" class="btn-close btn-close-white me-2 m-auto" data-bs-dismiss="toast"></button>
            </div>
        `;
        document.body.appendChild(toast);
        const bsToast = new bootstrap.Toast(toast);
        bsToast.show();
        
        // Remove toast after it's hidden
        toast.addEventListener('hidden.bs.toast', function() {
            toast.remove();
        });
    }).catch(function(err) {
        console.error('Failed to copy: ', err);
    });
}

// Format DID for display
function formatDID(did) {
    if (did.length > 40) {
        return did.substring(0, 20) + '...' + did.substring(did.length - 20);
    }
    return did;
}

// Validate DID format
function validateDID(did) {
    return did.startsWith('did:ssi:base58:z') && did.length > 20;
}

// Confirm before destructive actions
function confirmAction(message) {
    return confirm(message || 'Êtes-vous sûr de vouloir effectuer cette action?');
}
