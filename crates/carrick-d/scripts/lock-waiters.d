/* Question: who waits for the kernel's one lock, by caller? */
profile:::profile-99
/func(arg0) == "carrick_sync::lock::Lock::wait"/
{
    @waiters[stack()] = count();
}
