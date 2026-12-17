#include <mimalloc.h>

// Use the linked allocator's enum. An explicit host option takes precedence.
void synsema_configure_pages(void) {
    mi_option_set_default(mi_option_page_commit_on_demand, 1);
}
