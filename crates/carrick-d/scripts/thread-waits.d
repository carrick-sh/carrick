/* Question: where do kernel threads sleep? */
threads:::waits-99
{
    @sleeps[stack()] = count();
}
