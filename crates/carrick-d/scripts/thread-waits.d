/* Question: which kernel threads are sleeping, and how often? */
threads:::waits-99
{
    @sleeps[tid] = count();
}
